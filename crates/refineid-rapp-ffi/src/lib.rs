// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Narrow C ABI for the `RefineID` Windows remote-card UI.
//!
//! Raw pointers end in this crate. The typed pairing code is copied into an
//! owned Rust string before use; this computer's display name is its own
//! (`Windows - ` and the host name, RAPP v26.11.2 section 4.3 item 3). The
//! requester never holds a CAN, PIN, or PUK, so none can cross this boundary;
//! the phone-side proxy owns every credential. `WinUI` receives the optional
//! cardholder label and the signing target. The personal identifier and
//! the phone's free-form holder string stay outside the UI.
//!
//! The requester is long-lived, so this ABI is handle-based: a caller begins
//! a pairing with the code the phone shows, polls its state, confirms it,
//! then reads the paired card. Each handle owns one background pairing
//! thread that finds the phone by its DNS-SD `mode=pairing` record and dials
//! it (RAPP v26.11.2 section 2.2), and, after pairing, the live `Requester`
//! whose device-only credential store persists the pairing so the minidriver
//! can later load and use it behind this same ABI. A successful identity
//! read transfers its session to the offering watch (RAPP sections 8.3–8.4).
//! Browser identity has a grace period. Signing requires a live grant and
//! the displayed card's current signing offer.

#![expect(
    unsafe_code,
    reason = "this crate is the deliberately narrow C ABI boundary used by the C# UI process"
)]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_char;
use std::collections::HashMap;
use std::ffi::CString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::thread::JoinHandle;

use refineid_cms::identity::holder_line;
use refineid_cms::x509::{Name, OwnedCert, extract_key_usage};
use refineid_rapp::PairingCode;
use refineid_rapp::ProfileName;
use refineid_rapp_core::clock::unix_time_ms;
use refineid_rapp_core::engine::{
    OperationOutcome, PairingError, PairingSearchError, PeerIntroduction, Requester,
    RequesterConfig, Session, SessionError,
};
use refineid_rapp_core::ids::PairId;
use refineid_rapp_core::message::{
    CardPresence, CardReader, CardStatusMessage, CertificateFingerprint, CloseReason,
    ProgressEvent, ResultError,
};
use refineid_rapp_core::operations::{CardOperation, CardOperationResult, CertificateKind};
use refineid_rapp_core::store::{
    PairingRecord, PairingState, PairingStore, fingerprint_offer_stands,
};
use refineid_rapp_core::stream::{DialCause, PairingServices, StreamError, dial_session};
use refineid_rapp_core::transport::TcpFrameTransport;
use refineid_windows_credential_store::{ProtectedPairingStore, delete_pairing_set};
#[cfg(windows)]
use refineid_windows_credential_store::{install_browser_certificate, remove_browser_certificates};
use serde::Serialize;
use zeroize::Zeroizing;

/// Frame receive deadline on a dialed pairing connection.
const RECEIVE_DEADLINE_MS: u64 = 60_000;

/// How long one DNS-SD browse listens for custodian records.
const BROWSE_WINDOW_MS: u64 = 3_000;

/// How long a pairing looks for a phone in pairing mode: the lifetime of
/// the phone's offer (section 3.3 item 7).
const PAIRING_SEARCH_MS: u64 = refineid_rapp::OFFER_TTL_MS;

/// Browse rounds a card read makes before it answers that no remote card
/// is there.
const MAX_SESSION_BROWSE_ROUNDS: u32 = 3;

/// Operation expiry sent on the wire; the holder approves within this.
const OPERATION_EXPIRY_MS: u64 = 300_000;

/// Longest typed pairing code accepted, in bytes, before normalization.
const MAX_CODE_BYTES: usize = 64;

/// Longest granted-profile JSON array accepted, in bytes.
const MAX_GRANTED_BYTES: usize = 4_096;

/// Pause before the watch dials the phone again after losing it.
const WATCH_RETRY_MS: u64 = 15_000;

/// How often a pausing watch looks whether its handle ended.
const WATCH_TICK_MS: u64 = 1_000;

/// How often the offering session reads the pairing store again, so a
/// pairing forgotten meanwhile is closed with its `pairing_revoked` close.
const STORE_CHECK_INTERVAL_MS: u64 = 10_000;

/// Shown while the phone's PIN prompt is on screen.
const CONSENT_SHOWN_STATUS: &str = "Enter the PIN on your phone.";

/// Shown while the offering session reports no card on the phone and a
/// card reader attached to it.
const CARD_TO_READER_STATUS: &str = "Insert the card into the phone's card reader.";

/// Shown while the offering session reports no card on the phone and no
/// card reader attached to it.
const CARD_TO_PHONE_STATUS: &str = "Present the card to the phone.";

/// Shown while the phone's card cannot be confirmed by its certificate.
const CARD_UNCONFIRMED_STATUS: &str = "The phone's card could not be read.";

/// Shown for a typed code that is not six characters of the code alphabet.
const INVALID_CODE_STATUS: &str = "Type the six characters the phone shows.";

/// Shown when a pairing search ended with no phone tried.
const NONE_IN_PAIRING_MODE_STATUS: &str = "No phone in pairing mode was found on this network.";

/// Shown when every phone tried refused the typed code. It names no phone:
/// none has authenticated itself before a code is accepted.
const CODE_NOT_ACCEPTED_STATUS: &str = "The code was not accepted.";

/// Shown when the pairing with the phone that holds the code failed.
const PAIRING_INCOMPLETE_STATUS: &str = "The pairing did not complete.";

/// Shown when the store holds no confirmed pairing for the watch to serve.
const NO_PAIRING_STATUS: &str = "No phone is paired with this device.";

/// Shown instead while the pairing an earlier build stored, in a format
/// this build does not read, was removed and no phone is paired since.
const EARLIER_PAIRING_STATUS: &str = "The pairing was made with an earlier RefineID. Pair again.";

/// The line for a store that holds no usable pairing.
const fn no_pairing_status(store: &ProtectedPairingStore) -> &'static str {
    if store.earlier_pairing_removed() {
        EARLIER_PAIRING_STATUS
    } else {
        NO_PAIRING_STATUS
    }
}

/// The requester engine specialised to the device-only credential-store
/// pairing store.
type StreamRequester = Requester<ProtectedPairingStore>;

#[derive(Debug)]
struct ApiFailure {
    code: &'static str,
    message: String,
}

impl ApiFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Serialize)]
struct ApiError<'a> {
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ApiEnvelope<'a, T> {
    ok: bool,
    data: Option<&'a T>,
    error: Option<ApiError<'a>>,
}

#[derive(Serialize)]
struct BeginPairingDto {
    handle: u64,
}

#[derive(Serialize)]
struct PairingStateDto {
    state: &'static str,
    peer: Option<PeerDto>,
    pair_id_hex: Option<String>,
    message: Option<String>,
    /// Only a live report for this handle's own card permits its display.
    displayed_card: DisplayedCard,
}

#[derive(Serialize)]
struct PeerDto {
    display_name: String,
    platform: String,
    profiles: Vec<String>,
}

#[derive(Serialize)]
struct AckDto {
    ok: bool,
}

#[derive(Serialize)]
struct CardReadDto {
    identity: IdentityDto,
    target: PhoneSelectionDto,
}

#[derive(Serialize)]
struct PhoneSelectionDto {
    pair: [u8; refineid_rapp::PAIR_ID_SIZE],
    authentication: [u8; refineid_rapp::CERTIFICATE_FINGERPRINT_SIZE],
}

#[derive(Serialize)]
struct IdentityDto {
    display_name: Option<String>,
}

// Only the selected certificate can supply the visible name.
impl From<&IdentifiedCertificate> for IdentityDto {
    fn from(selected: &IdentifiedCertificate) -> Self {
        Self {
            display_name: holder_label(selected.certificate.view().subject),
        }
    }
}

fn holder_label(subject: Name<'_>) -> Option<String> {
    let person = subject.person_display_name()?;
    let organization = subject
        .organization_name()
        .filter(|name| !name.trim().is_empty());
    Some(holder_line(person, organization.as_ref()))
}

/// The phase of one pairing handle, shared between the background thread and
/// the calling threads that poll and confirm it.
enum Phase {
    Offer,
    AwaitingConfirmation {
        peer: PeerIntroduction,
        profiles: Vec<ProfileName>,
    },
    Paired {
        pair_id: PairId,
    },
    Denied,
    Revoked,
    VersionMismatch,
    Cancelled,
    Failed(String),
}

/// The live requester, parked here once pairing succeeds so a later read can
/// drive the card on the caller's thread.
struct Paired {
    requester: StreamRequester,
    pair_id: PairId,
}

/// Browser grace never keeps a disconnected identity on screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DisplayedCard {
    #[default]
    Unavailable,
    Present,
    Signing,
}

impl DisplayedCard {
    fn from_session(
        displayed: Option<CertificateFingerprint>,
        status: Option<CardStatusMessage>,
        signing: Option<CertificateFingerprint>,
    ) -> Self {
        let Some(CardStatusMessage {
            card: CardPresence::Present(current, ..),
            ..
        }) = status
        else {
            return Self::Unavailable;
        };
        if displayed != Some(current) {
            Self::Unavailable
        } else if signing == Some(current) {
            Self::Signing
        } else {
            Self::Present
        }
    }
}

/// State a pairing handle shares across threads.
struct Shared {
    phase: Phase,
    decision_tx: Option<Sender<Option<Vec<ProfileName>>>>,
    end_requested: bool,
    paired: Option<Paired>,
    displayed: Option<CertificateFingerprint>,
    card: DisplayedCard,
    /// A line for the user about the phone, or nothing.
    status: Option<String>,
}

/// One pairing handle: its shared state and the background pairing thread.
struct Handle {
    shared: Mutex<Shared>,
    thread: Option<JoinHandle<()>>,
}

static REGISTRY: LazyLock<Mutex<HashMap<u64, Handle>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Free a UTF-8 JSON string returned by this library.
///
/// `json` must be either null or a pointer returned by one of the
/// `refineid_rapp_*` functions in this library.
///
/// # Safety
///
/// A non-null `json` must be an unmodified pointer returned by this library,
/// and the caller must pass it to this function exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_rapp_string_free(json: *mut c_char) {
    if json.is_null() {
        return;
    }
    // SAFETY: The C ABI contract above requires a pointer produced by
    // CString::into_raw in reply_json. Reconstructing it exactly once returns
    // the allocation to Rust.
    drop(unsafe { CString::from_raw(json) });
}

/// Forget every stored pairing (RAPP v26.11.8 section 4.6).
///
/// This is the holder's local forget action: turning remote use off, which
/// removes every pairing record and its keys immediately. Forgetting an
/// empty store succeeds, so the action is idempotent.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_forget_pairings() -> *mut c_char {
    reply_json(|| {
        let forgotten = forget_every_pairing();
        // Off the UI thread, give the open session its bounded chance to
        // send pairing_revoked before the user can quit or pair again.
        if let Some(watch) = release_watch(None) {
            let _ = watch
                .finished
                .recv_timeout(std::time::Duration::from_millis(
                    refineid_rapp::QUIT_WITHDRAWAL_BOUND_MS,
                ));
        }
        forgotten.map(|()| AckDto { ok: true })
    })
}

/// Forgets every stored pairing and deletes the stored set.
fn forget_every_pairing() -> Result<(), ApiFailure> {
    let store = ProtectedPairingStore::load()
        .map_err(|error| ApiFailure::new("forget_failed", format!("{error}")))?;
    let mut requester = background_requester(store);
    for pair_id in requester.store().pair_ids() {
        requester
            .forget_pairing(pair_id)
            .map_err(|error| ApiFailure::new("forget_failed", format!("{error}")))?;
    }
    delete_pairing_set().map_err(|error| ApiFailure::new("forget_failed", format!("{error}")))?;
    Ok(())
}

/// A requester for work no user started from this handle.
fn background_requester(store: ProtectedPairingStore) -> StreamRequester {
    Requester::new(RequesterConfig::this_computer(), store)
}

/// Open the pairing this device already holds, without a new ceremony.
///
/// Returns `{ handle }` parked in the paired state, so
/// [`refineid_rapp_read_card`] drives the card through the stored pairing,
/// or `no_pairing` when the store holds no usable one. The handle is
/// released with [`refineid_rapp_end_pairing`] like any other.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_open_pairing() -> *mut c_char {
    reply_json(open_pairing)
}

/// Begin a pairing with the code the phone shows.
///
/// Returns `{ handle }` immediately, or `invalid_code` when the input is not
/// a six-character pairing code (RAPP v26.12.29 section 3.1). The background
/// thread finds the phone in pairing mode, dials it, reads its offer, and
/// runs the pairing handshake; the caller drives confirmation through
/// [`refineid_rapp_poll_pairing`] and [`refineid_rapp_confirm_pairing`].
///
/// # Safety
///
/// `code` must address `code_length` readable bytes for the duration of
/// the call, and the input must be UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_rapp_begin_pairing(
    code: *const u8,
    code_length: usize,
) -> *mut c_char {
    reply_json(|| {
        const ASCII_VERTICAL_TAB: u8 = b'\x0b';
        // SAFETY: The input is pointer- and bound-checked before the slice
        // is formed, then copied into owned Rust before use.
        let mut input =
            Zeroizing::new(unsafe { copy_bytes(code, code_length, MAX_CODE_BYTES, "code") }?);
        // Section 3.1 also permits ASCII whitespace between groups.
        for symbol in input.iter_mut() {
            if symbol.is_ascii_whitespace() || *symbol == ASCII_VERTICAL_TAB {
                *symbol = b' ';
            }
        }
        let entered = core::str::from_utf8(&input)
            .map_err(|_| ApiFailure::new("invalid_utf8", "The code must be UTF-8."))?;
        let code = PairingCode::parse(entered)
            .map_err(|_| ApiFailure::new("invalid_code", INVALID_CODE_STATUS))?;
        drop(input);
        begin_pairing(code)
    })
}

/// Poll the state of a pairing handle.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard yields a borrow that must outlive it in this lock chain"
)]
#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_poll_pairing(handle: u64) -> *mut c_char {
    reply_json(|| {
        let registry = lock_registry()?;
        let entry = registry
            .get(&handle)
            .ok_or_else(|| ApiFailure::new("unknown_handle", "No such pairing handle."))?;
        let shared = lock_shared(&entry.shared)?;
        Ok(handle_state(&shared))
    })
}

/// Confirm a pairing awaiting the caller's decision.
///
/// `granted` is a JSON array of profile names, or empty to grant exactly the
/// profiles the peer requested.
///
/// # Safety
///
/// `granted` must address `granted_length` readable UTF-8 bytes, or be null
/// with a zero length to grant every requested profile.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_rapp_confirm_pairing(
    handle: u64,
    granted: *const u8,
    granted_length: usize,
) -> *mut c_char {
    reply_json(|| {
        let profiles = if granted_length == 0 {
            Vec::new()
        } else {
            // SAFETY: pointer- and bound-checked before the slice is formed.
            let text = unsafe { copy_utf8(granted, granted_length, MAX_GRANTED_BYTES, "granted") }?;
            granted_profiles(&text)?
        };
        deliver_decision(handle, Some(profiles))?;
        Ok(AckDto { ok: true })
    })
}

/// The profiles a caller grants: a JSON array of registered profile names
/// (RAPP v26.11.2 section 9), parsed here, at the border.
fn granted_profiles(text: &str) -> Result<Vec<ProfileName>, ApiFailure> {
    let invalid = || {
        ApiFailure::new(
            "invalid_granted",
            "The granted profiles must be a JSON array of registered profile names.",
        )
    };
    serde_json::from_str::<Vec<String>>(text)
        .map_err(|_| invalid())?
        .iter()
        .map(|name| ProfileName::parse(name).ok_or_else(invalid))
        .collect()
}

/// Deny or cancel a pairing awaiting the caller's decision.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_cancel_pairing(handle: u64) -> *mut c_char {
    reply_json(|| {
        deliver_decision(handle, None)?;
        Ok(AckDto { ok: true })
    })
}

/// Read the paired identity once and leave its session with the handle.
/// Polling reports live signing availability until the handle is ended.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_read_card(handle: u64) -> *mut c_char {
    reply_json(|| {
        // Take the paired card out under a brief lock so the blocking read
        // does not hold the global registry while it waits for a session.
        let mut paired = take_paired(handle)?;
        let IdentityRead {
            card,
            mut session,
            certificate,
        } = match read_paired_card(handle, &mut paired) {
            Ok(read) => read,
            Err(error) => {
                registry_entry_apply(handle, |shared| shared.paired = Some(paired));
                return Err(error);
            }
        };
        let (finished, receiver) = channel();
        let started = registry_entry_apply(handle, |shared| {
            shared.displayed = Some(certificate.fingerprint);
            shared.card = DisplayedCard::from_session(
                shared.displayed,
                session.card_status(),
                session.document_card(),
            );
            if shared.end_requested {
                return false;
            }
            claim_watch(
                &mut active_watch(),
                Watch {
                    handle,
                    finished: receiver,
                },
                forget_browser_certificates,
            )
        });
        if started != Some(true) {
            paired
                .requester
                .disconnect(&mut session, CloseReason::UserDisconnect);
            return Err(no_remote_card());
        }
        std::thread::spawn(move || {
            offering_watch(handle, paired, session, certificate);
            drop(finished);
        });
        Ok(card)
    })
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard yields a borrow that must outlive it in this lock chain"
)]
fn take_paired(handle: u64) -> Result<Paired, ApiFailure> {
    let registry = lock_registry()?;
    let entry = registry
        .get(&handle)
        .ok_or_else(|| ApiFailure::new("unknown_handle", "No such pairing handle."))?;
    let mut shared = lock_shared(&entry.shared)?;
    shared.paired.take().ok_or_else(|| {
        ApiFailure::new(
            "not_paired",
            "This handle has no paired card, or a read is already in progress.",
        )
    })
}

/// End a pairing: stop its background thread and release the handle.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_end_pairing(handle: u64) -> *mut c_char {
    reply_json(|| {
        let removed = {
            let mut registry = lock_registry()?;
            registry.remove(&handle)
        };
        let Some(mut entry) = removed else {
            return Ok(AckDto { ok: true });
        };
        // Release a thread waiting for a decision. A thread blocked on the
        // network finishes on its receive deadline, sees the handle gone,
        // and drops the requester it owns; it is not joined here.
        if let Ok(mut shared) = entry.shared.lock() {
            shared.end_requested = true;
            if let Some(decision_tx) = shared.decision_tx.take() {
                let _ = decision_tx.send(None);
            }
        }
        drop(release_watch(Some(handle)));
        drop(entry.thread.take());
        Ok(AckDto { ok: true })
    })
}

fn begin_pairing(code: PairingCode) -> Result<BeginPairingDto, ApiFailure> {
    let pairing_store = ProtectedPairingStore::load()
        .map_err(|error| ApiFailure::new("pairing_store_unavailable", format!("{error}")))?;
    let requester = Requester::new(RequesterConfig::this_computer(), pairing_store);

    let handle_id = register_handle(Shared {
        phase: Phase::Offer,
        decision_tx: None,
        end_requested: false,
        paired: None,
        displayed: None,
        card: DisplayedCard::Unavailable,
        status: None,
    })?;
    // The thread reaches the shared state through the registry by handle id,
    // owning the pieces it moves and locking only briefly each time.
    let thread = std::thread::spawn(move || {
        pairing_thread(handle_id, requester, &code);
    });
    if let Ok(mut registry) = lock_registry()
        && let Some(entry) = registry.get_mut(&handle_id)
    {
        entry.thread = Some(thread);
    }
    Ok(BeginPairingDto { handle: handle_id })
}

fn open_pairing() -> Result<BeginPairingDto, ApiFailure> {
    let pairing_store = ProtectedPairingStore::load()
        .map_err(|error| ApiFailure::new("pairing_store_unavailable", format!("{error}")))?;
    let pair_id = pairing_store
        .usable_pairing()
        .map(PairingRecord::pair_id)
        .ok_or_else(|| ApiFailure::new(NO_PAIRING_CODE, no_pairing_status(&pairing_store)))?;
    let requester = Requester::new(RequesterConfig::this_computer(), pairing_store);
    let handle_id = register_handle(Shared {
        phase: Phase::Paired { pair_id },
        decision_tx: None,
        end_requested: false,
        paired: Some(Paired { requester, pair_id }),
        displayed: None,
        card: DisplayedCard::Unavailable,
        status: None,
    })?;
    Ok(BeginPairingDto { handle: handle_id })
}

/// Parks shared state in the registry under a fresh handle id.
fn register_handle(shared: Shared) -> Result<u64, ApiFailure> {
    let handle_id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    lock_registry()?.insert(
        handle_id,
        Handle {
            shared: Mutex::new(shared),
            thread: None,
        },
    );
    Ok(handle_id)
}

/// Tries the typed code with each phone in pairing mode found, dialing
/// each with the pairing preamble (RAPP v26.11.2 section 4.2, "Trying Each
/// Custodian in Pairing Mode"), until one pairs, every one tried refuses
/// the code, the search time passes, or the handle ends.
fn pairing_thread(handle_id: u64, mut requester: StreamRequester, code: &PairingCode) {
    let mut services = PairingServices::new(
        std::time::Duration::from_millis(PAIRING_SEARCH_MS),
        browse_window(),
        receive_deadline(),
        || ended(handle_id),
    );
    let confirm = |peer: &PeerIntroduction, offered: &[ProfileName]| -> Option<Vec<ProfileName>> {
        let (decision_tx, decision_rx) = channel::<Option<Vec<ProfileName>>>();
        if !publish_decision_sender(handle_id, decision_tx) {
            return None;
        }
        set_awaiting(handle_id, peer, offered);
        match decision_rx.recv() {
            Ok(Some(granted)) => Some(if granted.is_empty() {
                offered.to_vec()
            } else {
                granted
            }),
            Ok(None) | Err(_) => None,
        }
    };
    match requester.pair_with_entry(code, &mut services, confirm) {
        Ok((pair_id, _)) => finish_pairing(handle_id, requester, pair_id),
        Err(error) => {
            registry_entry_apply(handle_id, |shared| {
                shared.decision_tx = None;
                shared.phase = if shared.end_requested {
                    Phase::Cancelled
                } else {
                    search_failure_phase(error)
                };
            });
        }
    }
}

fn finish_pairing(handle_id: u64, mut requester: StreamRequester, pair_id: PairId) {
    // This device holds one phone. A pairing made afresh replaces whatever
    // was stored before, together with the certificate the old phone left
    // for browsers. Only an open session can notify the old phone (§4.6).
    let stale: Vec<PairId> = requester
        .store()
        .pair_ids()
        .into_iter()
        .filter(|stored| *stored != pair_id)
        .collect();
    if !stale.is_empty() {
        clear_older_offer(handle_id);
        for stored in stale {
            let _ = requester.forget_pairing(stored);
        }
    }
    if !requester
        .store()
        .get(pair_id)
        .is_ok_and(PairingRecord::serves)
    {
        refineid_dev_errors::report!(
            RappBridge,
            "pairing failed",
            "the stored pairing is unreadable"
        );
        set_phase(
            handle_id,
            Phase::Failed("The stored pairing could not be read.".to_owned()),
        );
        return;
    }
    // If the handle is gone, the closure is never run and the moved
    // requester is dropped here instead.
    let _stored = registry_entry_apply(handle_id, move |shared| {
        shared.decision_tx = None;
        shared.phase = Phase::Paired { pair_id };
        shared.paired = Some(Paired { requester, pair_id });
    });
}

/// The error code of a device with no usable pairing: a state the app asks
/// about on every start, not a failure.
const NO_PAIRING_CODE: &str = "no_pairing";

/// Whether an FFI error code should be logged to the developer error log.
fn should_report_failure(code: &str) -> bool {
    code != NO_PAIRING_CODE
}

/// The failure a card read answers when no remote card is there,
/// whatever the phone's state: the pairing reads as absent.
fn no_remote_card() -> ApiFailure {
    ApiFailure::new(NO_PAIRING_CODE, NO_PAIRING_STATUS)
}

/// The open session and the certificate returned by its identity read.
struct IdentityRead {
    card: CardReadDto,
    session: Session<TcpFrameTransport>,
    certificate: IdentifiedCertificate,
}

fn read_paired_card(handle_id: u64, paired: &mut Paired) -> Result<IdentityRead, ApiFailure> {
    let mut outcome = Err(StreamError::Unreachable);
    for _ in 0..MAX_SESSION_BROWSE_ROUNDS {
        if ended(handle_id) {
            return Err(no_remote_card());
        }
        let Some(keys) = serving_keys(&paired.requester, paired.pair_id) else {
            return Err(no_remote_card());
        };
        outcome = dial_session(keys, &[], browse_window(), DialCause::ConsumerRequest);
        if matches!(outcome, Ok(_) | Err(StreamError::Withdrawn)) {
            break;
        }
    }
    // A dial that opened no session reads as no pairing: the phone is
    // shown only through its card (RAPP v26.11.2 section 4.7), exactly as
    // if no phone were there. A withdrawn phone answers at once, dialing
    // nothing more (section 4.5 item 6).
    let session_transport = outcome.map_err(|_| no_remote_card())?;

    let mut session = match paired.requester.connect(paired.pair_id, session_transport) {
        Ok(session) => session,
        Err(SessionError::ClosedByPeer(CloseReason::PairingRevoked)) => {
            // The engine revoked the pairing in the store (section 4.6
            // item 4); what it offered goes with it.
            clear_older_offer(handle_id);
            return Err(revoked_failure());
        }
        Err(error) => return Err(ApiFailure::new("session_failed", format!("{error}"))),
    };

    let result = run_operation(
        handle_id,
        paired,
        &mut session,
        &CardOperation::ReadIdentity,
    );
    if session.treatment() == Some(refineid_rapp::RequesterSessionEnd::Revoked) {
        clear_older_offer(handle_id);
        return Err(revoked_failure());
    }
    let CardOperationResult::Identity(identity) = result? else {
        return Err(unexpected_result("read_identity"));
    };
    let Some(certificate) =
        authentication_certificate(session.card_status(), identity.certificates)
    else {
        paired
            .requester
            .disconnect(&mut session, CloseReason::UserDisconnect);
        return Err(ApiFailure::new(
            "no_certificate",
            "The phone sent no certificate with the identity.",
        ));
    };
    Ok(IdentityRead {
        card: CardReadDto {
            identity: IdentityDto::from(&certificate),
            target: PhoneSelectionDto {
                pair: *session.pair_id().as_bytes(),
                authentication: *certificate.fingerprint.as_bytes(),
            },
        },
        session,
        certificate,
    })
}

/// Keep the identity session alive (RAPP section 8.3). A deliberate local close
/// leaves discovery idle while the same phone is continuously in sight.
fn offering_watch(
    handle_id: u64,
    mut paired: Paired,
    mut session: Session<TcpFrameTransport>,
    certificate: IdentifiedCertificate,
) {
    let mut offer = Offer::from_identity(session.card_status(), certificate);
    let pair_id = paired.pair_id;
    loop {
        hold_offering_session(handle_id, &mut paired.requester, &mut session, &mut offer);
        registry_entry_apply(handle_id, |shared| {
            shared.card = DisplayedCard::Unavailable;
        });
        clear_watch_status(handle_id);
        if !watching(handle_id) {
            // Forget can remove the record and release the handle between store checks.
            if session.end().is_none() {
                let _ = close_if_forgotten(&mut paired.requester, &mut session);
            }
            paired
                .requester
                .disconnect(&mut session, CloseReason::UserDisconnect);
            break;
        }
        if session.treatment() == Some(refineid_rapp::RequesterSessionEnd::Revoked) {
            end_revoked(handle_id, &mut offer);
            return;
        }
        with_offer(handle_id, || {
            sync_offer(&paired.requester, pair_id, &mut offer);
        });
        if serving_keys(&paired.requester, pair_id).is_none() {
            break;
        }
        if session.treatment() != Some(refineid_rapp::RequesterSessionEnd::Loss) {
            wait_watching(
                handle_id,
                retry_pause_ms(&paired.requester, pair_id, &offer),
            );
        }
        let Some(next) = reconnect(handle_id, &mut paired, &mut offer) else {
            break;
        };
        session = next;
        offer.checked = None;
    }
    with_offer(handle_id, || withdraw_offer(&mut offer));
}

fn reconnect(
    handle_id: u64,
    paired: &mut Paired,
    offer: &mut Offer,
) -> Option<Session<TcpFrameTransport>> {
    let pair_id = paired.pair_id;
    let requester = &mut paired.requester;
    while watching(handle_id) {
        if let Err(error) = requester.store_mut().refresh() {
            refineid_dev_errors::report!(RappBridge, "pairing store not loaded", error);
            with_offer(handle_id, || withdraw_offer(offer));
            wait_watching(handle_id, WATCH_RETRY_MS);
            continue;
        }
        with_offer(handle_id, || sync_offer(requester, pair_id, offer));
        let Some(keys) = serving_keys(requester, pair_id) else {
            set_phase(handle_id, Phase::Cancelled);
            break;
        };
        match dial_session(keys, &[], browse_window(), DialCause::Holding) {
            Ok(transport) => match requester.connect(pair_id, transport) {
                Ok(session) => return Some(session),
                Err(SessionError::ClosedByPeer(CloseReason::PairingRevoked)) => {
                    end_revoked(handle_id, offer);
                    break;
                }
                Err(_) => with_offer(handle_id, || sync_offer(requester, pair_id, offer)),
            },
            Err(StreamError::Withdrawn) => {
                requester.store_mut().drop_card_sighting(pair_id);
                with_offer(handle_id, || sync_offer(requester, pair_id, offer));
            }
            Err(_) => {}
        }
        wait_watching(handle_id, retry_pause_ms(requester, pair_id, offer));
    }
    None
}

/// Only an authenticated peer revocation produces a revocation notice.
fn end_revoked(handle_id: u64, offer: &mut Offer) {
    set_phase(handle_id, Phase::Revoked);
    with_offer(handle_id, || withdraw_offer(offer));
}

fn revoked_failure() -> ApiFailure {
    ApiFailure::new("revoked", "The phone removed this pairing.")
}

/// Pauses the watch for `milliseconds`, ending early once its handle ends,
/// so the offer is withdrawn within a tick of it.
fn wait_watching(handle_id: u64, milliseconds: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(milliseconds);
    while watching(handle_id) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(std::time::Duration::from_millis(WATCH_TICK_MS)));
    }
}

/// The retry pause, cut short at the moment the standing offer lapses, so
/// its withdrawal lands when the grace ends and never before (section 8.4
/// item 3).
fn retry_pause_ms(requester: &StreamRequester, pair_id: PairId, offer: &Offer) -> u64 {
    if offer.offered.is_none() {
        return WATCH_RETRY_MS;
    }
    requester
        .store()
        .card_sighting(pair_id)
        .map_or(WATCH_RETRY_MS, |sighting| {
            WATCH_RETRY_MS.min(sighting.offer_lapses_at_ms().saturating_sub(unix_time_ms()))
        })
}

/// What the offering session has offered to browsers.
#[derive(Default)]
struct Offer {
    /// The certificate offered: which pairing's, and which card's.
    offered: Option<Offered>,
    /// The fingerprint last acted on on this session, offered or not.
    checked: Option<CertificateFingerprint>,
    /// The certificate read on the latest session, held in memory only
    /// while its offer may stand.
    learned: Option<IdentifiedCertificate>,
}

impl Offer {
    /// Reuse a certificate only when this session identified it. A fallback
    /// chosen by key usage alone needs confirmation from a card report.
    fn from_identity(
        status: Option<CardStatusMessage>,
        certificate: IdentifiedCertificate,
    ) -> Self {
        match status {
            Some(CardStatusMessage {
                card: CardPresence::Present(id, ..),
                ..
            }) if id == certificate.fingerprint => Self {
                offered: None,
                checked: Some(id),
                learned: Some(certificate),
            },
            _ => Self::default(),
        }
    }
}

/// One certificate offered to browsers.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Offered {
    pair_id: PairId,
    card: CertificateFingerprint,
}

/// Brings the browsers' offer in line with the certificate the pairing's
/// identity is offered on now (section 8.4 item 3); another card's
/// certificate is withdrawn before this one is installed, as installing adds
/// a certificate beside it.
fn sync_offer(requester: &StreamRequester, pair_id: PairId, offer: &mut Offer) {
    let standing = offer.learned.as_ref().filter(|certificate| {
        fingerprint_offer_stands(
            requester.store(),
            pair_id,
            certificate.fingerprint,
            unix_time_ms(),
        )
    });
    let Some(certificate) = standing else {
        // The phone is gone past the grace, or the pairing or the card
        // changed: nothing of the certificate is kept.
        withdraw_offer(offer);
        return;
    };
    let wanted = Offered {
        pair_id,
        card: certificate.fingerprint,
    };
    if offer.offered == Some(wanted) {
        return;
    }
    if offer.offered.take().is_some() {
        forget_browser_certificates();
    }
    if offer_to_browsers(&certificate.certificate, pair_id).is_ok() {
        offer.offered = Some(wanted);
    }
}

/// Keeps the offering session alive and follows its card status until the
/// session ends or the handle does.
fn hold_offering_session(
    handle_id: u64,
    requester: &mut StreamRequester,
    session: &mut Session<TcpFrameTransport>,
    offer: &mut Offer,
) {
    let pair_id = session.pair_id();
    let mut store_checked = std::time::Instant::now();
    while watching(handle_id) && session.end().is_none() {
        let card = session.card_status();
        match card {
            Some(CardStatusMessage {
                card: CardPresence::Present(fingerprint, ..),
                ..
            }) if offer.checked != Some(fingerprint) => {
                // This read can process another card report before it returns.
                registry_entry_apply(handle_id, |shared| {
                    shared.card = DisplayedCard::Unavailable;
                });
                offer.checked = Some(fingerprint);
                // The session recorded the card it hears, so another card's
                // offer goes before this one's certificate is read.
                with_offer(handle_id, || sync_offer(requester, pair_id, offer));
                if learns_confirmed_certificate(requester, session, fingerprint, offer) {
                    clear_watch_status(handle_id);
                } else {
                    set_watch_status(handle_id, CARD_UNCONFIRMED_STATUS);
                }
            }
            Some(CardStatusMessage {
                card: CardPresence::Absent,
                reader,
                ..
            }) => {
                // The offer stands through the grace (section 8.4 item 3).
                offer.checked = None;
                set_watch_status(handle_id, card_request_status(reader));
            }
            Some(CardStatusMessage {
                card: CardPresence::Present(..),
                ..
            })
            | None => {}
        }
        if session.end().is_some() || !watching(handle_id) {
            break;
        }
        registry_entry_apply(handle_id, |shared| {
            shared.card = DisplayedCard::from_session(
                shared.displayed,
                session.card_status(),
                session.document_card(),
            );
        });
        if store_checked.elapsed() >= std::time::Duration::from_millis(STORE_CHECK_INTERVAL_MS) {
            store_checked = std::time::Instant::now();
            if let Some(phase) = close_if_forgotten(requester, session) {
                set_phase(handle_id, phase);
                return;
            }
        }
        with_offer(handle_id, || sync_offer(requester, pair_id, offer));
        if !watching(handle_id) || requester.keep_alive(session).is_err() {
            break;
        }
    }
}

/// What the user is asked while the phone reports no card: the phone's card
/// reader is named only while the phone reports one attached (RAPP
/// v26.11.2 section 8.4 item 6).
const fn card_request_status(reader: CardReader) -> &'static str {
    match reader {
        CardReader::Attached => CARD_TO_READER_STATUS,
        CardReader::Absent => CARD_TO_PHONE_STATUS,
    }
}

/// Whether the session gave the certificate of the card whose fingerprint
/// it reports (RAPP v26.11.2 section 8.4 item 2): read on the session and
/// kept in `offer`'s memory only when the phone confirmed its fingerprint.
fn learns_confirmed_certificate(
    requester: &mut StreamRequester,
    session: &mut Session<TcpFrameTransport>,
    fingerprint: CertificateFingerprint,
    offer: &mut Offer,
) -> bool {
    let read = requester.execute(
        session,
        &CardOperation::ReadCertificate {
            kind: CertificateKind::Authentication,
        },
        OPERATION_EXPIRY_MS,
    );
    let Ok(OperationOutcome::Completed(CardOperationResult::Certificate(der))) = read else {
        return false;
    };
    let Some(certificate) = IdentifiedCertificate::parse(&der)
        .filter(|certificate| certificate.fingerprint == fingerprint)
    else {
        return false;
    };
    offer.learned = Some(certificate);
    true
}

/// Closes the session when its pairing no longer serves: one removed by the
/// user gets a best-effort `pairing_revoked` close now (RAPP v26.11.8
/// section 4.6); one already revoked by the phone is closed normally. A
/// store that cannot be read changes nothing.
fn close_if_forgotten(
    requester: &mut StreamRequester,
    session: &mut Session<TcpFrameTransport>,
) -> Option<Phase> {
    requester.store_mut().refresh().ok()?;
    match requester
        .store()
        .get(session.pair_id())
        .ok()
        .map(PairingRecord::state)
    {
        Some(PairingState::Serving) => None,
        None => {
            let _ = requester.forget_pairing_in_session(session);
            Some(Phase::Cancelled)
        }
        Some(state) => {
            requester.disconnect(session, CloseReason::UserDisconnect);
            Some(if state == (PairingState::Revoked { by_peer: true }) {
                Phase::Revoked
            } else {
                Phase::Cancelled
            })
        }
    }
}

/// Bind the wire fingerprint to the losslessly decoded certificate at ingress.
struct IdentifiedCertificate {
    certificate: OwnedCert,
    fingerprint: CertificateFingerprint,
}

impl IdentifiedCertificate {
    fn parse(der: &[u8]) -> Option<Self> {
        Some(Self {
            certificate: OwnedCert::from_der(der).ok()?,
            fingerprint: CertificateFingerprint::of_certificate(der),
        })
    }
}

/// The engine's record of a pairing that serves.
fn serving_keys(
    requester: &StreamRequester,
    pair_id: PairId,
) -> Option<&refineid_rapp::PairRecord> {
    requester
        .store()
        .get(pair_id)
        .ok()
        .and_then(PairingRecord::serving_record)
}

/// The authentication certificate among those an identity read answered
/// with, in whatever order (RAPP v26.11.2 section 9.1 fixes none): the one
/// whose fingerprint the session's card status names (section 8.4 item 2),
/// or, before the phone has named one, the first whose key usage is an
/// authentication certificate's. Each is parsed here, at the border.
fn authentication_certificate(
    card: Option<CardStatusMessage>,
    certificates: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> Option<IdentifiedCertificate> {
    let mut parsed = certificates
        .into_iter()
        .filter_map(|der| IdentifiedCertificate::parse(der.as_ref()));
    match card {
        Some(CardStatusMessage {
            card: CardPresence::Present(fingerprint, ..),
            ..
        }) => parsed.find(|certificate| certificate.fingerprint == fingerprint),
        Some(CardStatusMessage {
            card: CardPresence::Absent,
            ..
        })
        | None => parsed.find(|candidate| has_authentication_key_usage(&candidate.certificate)),
    }
}

/// Whether the certificate's key usage (RFC 5280 section 4.2.1.3) asserts
/// `digitalSignature` without `nonRepudiation`: the card's authentication
/// certificate, not its signature certificate, whose key usage FINEID S2
/// fixes to `nonRepudiation` alone.
fn has_authentication_key_usage(certificate: &OwnedCert) -> bool {
    certificate
        .view()
        .extensions_der()
        .as_deref()
        .and_then(extract_key_usage)
        .is_some_and(|usage| usage.digital_signature && !usage.non_repudiation)
}

/// Only the current watch may change the shared browser offer. An old
/// thread can finish network I/O after the app has already opened a new card.
struct Watch {
    handle: u64,
    finished: Receiver<()>,
}

static WATCH: Mutex<Option<Watch>> = Mutex::new(None);

fn active_watch() -> MutexGuard<'static, Option<Watch>> {
    WATCH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Handles increase at allocation. A late read cannot displace a newer one.
fn claim_watch(current: &mut Option<Watch>, next: Watch, clear: impl FnOnce()) -> bool {
    if current
        .as_ref()
        .is_some_and(|watch| watch.handle >= next.handle)
    {
        return false;
    }
    if current.replace(next).is_some() {
        clear();
    }
    true
}

fn clear_older_offer(handle: u64) {
    let mut watch = active_watch();
    if watch.as_ref().is_none_or(|current| current.handle < handle) {
        *watch = None;
        forget_browser_certificates();
    }
    drop(watch);
}

fn owns_offer(watch: Option<&Watch>, handle: u64) -> bool {
    watch.is_some_and(|current| current.handle == handle)
}

fn watching(handle: u64) -> bool {
    owns_offer(active_watch().as_ref(), handle)
}

/// Forget releases any watch. Ending a handle releases only its own.
fn release_watch(handle: Option<u64>) -> Option<Watch> {
    let mut watch = active_watch();
    if handle.is_some_and(|id| !owns_offer(watch.as_ref(), id)) {
        return None;
    }
    let previous = watch.take();
    forget_browser_certificates();
    drop(watch);
    previous
}

fn with_offer(handle: u64, change: impl FnOnce()) {
    let watch = active_watch();
    if owns_offer(watch.as_ref(), handle) {
        change();
    }
    drop(watch);
}

/// Whether `status` is a line the offering watch wrote, as opposed to one an
/// operation wrote about its own progress.
fn is_watch_status(status: &str) -> bool {
    matches!(
        status,
        CARD_TO_READER_STATUS
            | CARD_TO_PHONE_STATUS
            | CARD_UNCONFIRMED_STATUS
            | NO_PAIRING_STATUS
            | EARLIER_PAIRING_STATUS
    )
}

/// Removes the watch's own line and leaves an operation's line in place.
fn clear_watch_status(handle_id: u64) {
    registry_entry_apply(handle_id, |shared| {
        if shared.status.as_deref().is_some_and(is_watch_status) {
            shared.status = None;
        }
    });
}

/// Withdraws the offer at once, if one stands, and forgets the learned
/// certificate.
fn withdraw_offer(offer: &mut Offer) {
    offer.learned = None;
    if offer.offered.take().is_some() {
        forget_browser_certificates();
    }
}

/// Tells the user what the watch sees; the offer is left to [`sync_offer`].
fn set_watch_status(handle_id: u64, status: &str) {
    registry_entry_apply(handle_id, |shared| {
        shared.status = Some(status.to_owned());
    });
}

/// Places the certificate in the user's certificate store, bound to the
/// `RefineID` key storage provider, so Edge and Chrome offer it.
#[cfg(windows)]
fn offer_to_browsers(certificate: &OwnedCert, pair_id: PairId) -> Result<(), ApiFailure> {
    install_browser_certificate(certificate, pair_id).map_err(|error| {
        refineid_dev_errors::report!(RappBridge, "certificate not offered to browsers", error);
        ApiFailure::new("certificate_store_failed", format!("{error}"))
    })
}

#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Windows arm fails; this one keeps the caller's signature"
)]
const fn offer_to_browsers(_certificate: &OwnedCert, _pair_id: PairId) -> Result<(), ApiFailure> {
    Ok(())
}

/// Removes the certificates the app placed for browsers.
#[cfg(windows)]
fn forget_browser_certificates() {
    // Forgetting the pairing is the action that matters; a certificate
    // left behind opens nothing without it.
    if let Err(error) = remove_browser_certificates() {
        refineid_dev_errors::report!(RappBridge, "offered certificates not withdrawn", error);
    }
}

#[cfg(not(windows))]
const fn forget_browser_certificates() {}

fn run_operation(
    handle_id: u64,
    paired: &mut Paired,
    session: &mut Session<TcpFrameTransport>,
    operation: &CardOperation,
) -> Result<CardOperationResult, ApiFailure> {
    let outcome =
        paired
            .requester
            .execute_observed(session, operation, OPERATION_EXPIRY_MS, &mut |event| {
                if event == ProgressEvent::ConsentShown {
                    registry_entry_apply(handle_id, |shared| {
                        shared.status = Some(CONSENT_SHOWN_STATUS.to_owned());
                    });
                }
            });
    registry_entry_apply(handle_id, |shared| shared.status = None);
    let outcome =
        outcome.map_err(|error| ApiFailure::new("operation_not_admitted", format!("{error}")))?;
    match outcome {
        OperationOutcome::Completed(result) => Ok(result),
        OperationOutcome::Rejected(ResultError::CardError) => Err(ApiFailure::new(
            "card_unavailable",
            "The phone could not read the card.",
        )),
        OperationOutcome::Rejected(ResultError::UserCancelled) => Err(ApiFailure::new(
            "denied",
            "The holder denied the request on the phone.",
        )),
        OperationOutcome::Rejected(error) => Err(ApiFailure::new(
            "rejected",
            format!("The phone refused the request: {}.", error.as_str()),
        )),
        OperationOutcome::Cancelled(_) => Err(ApiFailure::new(
            "cancelled",
            "The request expired before the phone answered.",
        )),
        OperationOutcome::Refused(error) => Err(ApiFailure::new(
            "refused",
            format!("The phone refused the request: {}.", error.as_str()),
        )),
        OperationOutcome::Lost => Err(ApiFailure::new(
            "lost",
            "The connection to the phone ended before it answered.",
        )),
    }
}

fn unexpected_result(action: &str) -> ApiFailure {
    ApiFailure::new(
        "unexpected_result",
        format!("The card returned an unexpected result for {action}."),
    )
}

/// The handle's state as the caller sees it: the phase, and, once a card
/// has been read, what the offering session says about the phone.
fn handle_state(shared: &Shared) -> PairingStateDto {
    let mut dto = state_dto(&shared.phase);
    if !shared.end_requested && matches!(shared.phase, Phase::Paired { .. }) {
        dto.displayed_card = shared.card;
    }
    if dto.message.is_none() {
        dto.message.clone_from(&shared.status);
    }
    dto
}

fn state_dto(phase: &Phase) -> PairingStateDto {
    let mut introduction = None;
    let mut pair_id_hex = None;
    let mut failure = None;
    let state = match phase {
        Phase::Offer => "offer",
        Phase::AwaitingConfirmation { peer, profiles } => {
            introduction = Some(PeerDto {
                display_name: peer.display_name.as_str().to_owned(),
                platform: peer.platform.clone(),
                profiles: profiles
                    .iter()
                    .map(|profile| profile.as_str().to_owned())
                    .collect(),
            });
            "awaiting_confirmation"
        }
        Phase::Paired { pair_id } => {
            pair_id_hex = Some(hex::encode(pair_id.as_bytes()));
            "paired"
        }
        Phase::Denied => "denied",
        Phase::Revoked => "revoked",
        Phase::VersionMismatch => "version_mismatch",
        Phase::Cancelled => "cancelled",
        Phase::Failed(message) => {
            failure = Some(message.clone());
            "failed"
        }
    };
    PairingStateDto {
        state,
        peer: introduction,
        pair_id_hex,
        message: failure,
        displayed_card: DisplayedCard::Unavailable,
    }
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard yields a borrow that must outlive it in this lock chain"
)]
fn deliver_decision(handle: u64, decision: Option<Vec<ProfileName>>) -> Result<(), ApiFailure> {
    let registry = lock_registry()?;
    let entry = registry
        .get(&handle)
        .ok_or_else(|| ApiFailure::new("unknown_handle", "No such pairing handle."))?;
    let mut shared = lock_shared(&entry.shared)?;
    let is_deny = decision.is_none();
    let Some(decision_tx) = shared.decision_tx.take() else {
        return Err(ApiFailure::new(
            "not_awaiting",
            "This pairing is not awaiting a decision.",
        ));
    };
    decision_tx.send(decision).map_err(|_| {
        ApiFailure::new(
            "decision_undeliverable",
            "The pairing thread is no longer waiting.",
        )
    })?;
    if is_deny {
        shared.phase = Phase::Denied;
    }
    Ok(())
}

fn set_awaiting(handle_id: u64, peer: &PeerIntroduction, offered: &[ProfileName]) {
    registry_entry_apply(handle_id, |shared| {
        shared.phase = Phase::AwaitingConfirmation {
            peer: peer.clone(),
            profiles: offered.to_vec(),
        };
    });
}

fn set_phase(handle_id: u64, phase: Phase) {
    registry_entry_apply(handle_id, |shared| {
        shared.phase = phase;
    });
}

fn publish_decision_sender(handle_id: u64, decision_tx: Sender<Option<Vec<ProfileName>>>) -> bool {
    registry_entry_apply(handle_id, move |shared| {
        shared.decision_tx = Some(decision_tx);
    })
    .is_some()
}

/// The phase a pairing search that paired with no phone ends in.
fn search_failure_phase(error: PairingSearchError) -> Phase {
    match error {
        PairingSearchError::VersionMismatch => Phase::VersionMismatch,
        PairingSearchError::Stopped => Phase::Cancelled,
        PairingSearchError::Ceremony(PairingError::DeniedLocally | PairingError::AbortedByPeer) => {
            Phase::Denied
        }
        PairingSearchError::InvalidCode => Phase::Failed(INVALID_CODE_STATUS.to_owned()),
        PairingSearchError::NoneInPairingMode => {
            Phase::Failed(NONE_IN_PAIRING_MODE_STATUS.to_owned())
        }
        PairingSearchError::NotAccepted => Phase::Failed(CODE_NOT_ACCEPTED_STATUS.to_owned()),
        PairingSearchError::Ceremony(_) => Phase::Failed(PAIRING_INCOMPLETE_STATUS.to_owned()),
    }
}

/// Applies `update` to a handle's shared state, returning `Some(())` when the
/// handle still exists.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard yields a borrow that must outlive it in this lock chain"
)]
fn registry_entry_apply<R, F: FnOnce(&mut Shared) -> R>(handle_id: u64, update: F) -> Option<R> {
    let registry = REGISTRY.lock().ok()?;
    let entry = registry.get(&handle_id)?;
    let mut shared = entry.shared.lock().ok()?;
    Some(update(&mut shared))
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard yields a borrow that must outlive it in this lock chain"
)]
fn ended(handle_id: u64) -> bool {
    let Ok(registry) = REGISTRY.lock() else {
        return true;
    };
    let Some(entry) = registry.get(&handle_id) else {
        return true;
    };
    let Ok(shared) = entry.shared.lock() else {
        return true;
    };
    shared.end_requested
}

const fn receive_deadline() -> std::time::Duration {
    std::time::Duration::from_millis(RECEIVE_DEADLINE_MS)
}

const fn browse_window() -> std::time::Duration {
    std::time::Duration::from_millis(BROWSE_WINDOW_MS)
}

fn lock_registry() -> Result<MutexGuard<'static, HashMap<u64, Handle>>, ApiFailure> {
    REGISTRY
        .lock()
        .map_err(|_| ApiFailure::new("state_poisoned", "The requester registry is unusable."))
}

fn lock_shared(shared: &Mutex<Shared>) -> Result<MutexGuard<'_, Shared>, ApiFailure> {
    shared
        .lock()
        .map_err(|_| ApiFailure::new("state_poisoned", "The pairing state is unusable."))
}

unsafe fn copy_utf8(
    input: *const u8,
    length: usize,
    maximum: usize,
    label: &'static str,
) -> Result<String, ApiFailure> {
    // SAFETY: copy_bytes validates the pointer and bound before reading.
    let bytes = unsafe { copy_bytes(input, length, maximum, label) }?;
    String::from_utf8(bytes)
        .map_err(|_| ApiFailure::new("invalid_utf8", format!("{label} was not valid UTF-8")))
}

unsafe fn copy_bytes(
    input: *const u8,
    length: usize,
    maximum: usize,
    label: &'static str,
) -> Result<Vec<u8>, ApiFailure> {
    if length == 0 {
        return Err(ApiFailure::new(
            "empty_input",
            format!("{label} must not be empty"),
        ));
    }
    if length > maximum {
        return Err(ApiFailure::new(
            "input_too_long",
            format!("{label} exceeds the accepted length"),
        ));
    }
    if input.is_null() {
        return Err(ApiFailure::new(
            "null_input",
            format!("{label} pointer was null"),
        ));
    }
    // SAFETY: The caller's C ABI obligation is that input points to at least
    // length readable bytes. The checks above reject null and cap length
    // before the slice is formed; to_vec immediately detaches it.
    Ok(unsafe { core::slice::from_raw_parts(input, length) }.to_vec())
}

fn reply_json<T, F>(operation: F) -> *mut c_char
where
    T: Serialize,
    F: FnOnce() -> Result<T, ApiFailure>,
{
    let result = catch_unwind(AssertUnwindSafe(operation));
    let json = match result {
        Ok(Ok(data)) => serialize_envelope(&ApiEnvelope {
            ok: true,
            data: Some(&data),
            error: None,
        }),
        Ok(Err(error)) => {
            if should_report_failure(error.code) {
                refineid_dev_errors::report!(RappBridge, "requester call failed", name error.code);
            }
            serialize_envelope::<T>(&ApiEnvelope {
                ok: false,
                data: None,
                error: Some(ApiError {
                    code: error.code,
                    message: &error.message,
                }),
            })
        }
        Err(_) => {
            refineid_dev_errors::report!(RappBridge, "requester call failed", "panic");
            serialize_envelope::<T>(&ApiEnvelope {
                ok: false,
                data: None,
                error: Some(ApiError {
                    code: "internal_panic",
                    message: "The native requester stopped unexpectedly.",
                }),
            })
        }
    };
    CString::new(json).map_or(core::ptr::null_mut(), CString::into_raw)
}

fn serialize_envelope<T: Serialize>(envelope: &ApiEnvelope<'_, T>) -> String {
    serde_json::to_string(envelope).unwrap_or_else(|_| {
        "{\"ok\":false,\"data\":null,\"error\":{\"code\":\"serialization_failed\",\"message\":\"The native response could not be encoded.\"}}".to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CARD_TO_PHONE_STATUS, CARD_TO_READER_STATUS, CARD_UNCONFIRMED_STATUS,
        CODE_NOT_ACCEPTED_STATUS, CONSENT_SHOWN_STATUS, DisplayedCard, EARLIER_PAIRING_STATUS,
        IdentifiedCertificate, IdentityDto, NO_PAIRING_STATUS, NONE_IN_PAIRING_MODE_STATUS, Offer,
        PAIRING_INCOMPLETE_STATUS, Phase, authentication_certificate, card_request_status,
        granted_profiles, is_watch_status, no_remote_card, search_failure_phase,
        should_report_failure, state_dto,
    };
    use refineid_cms::x509::OwnedCert;
    use refineid_rapp::ProfileName;
    use refineid_rapp_core::engine::{PairingError, PairingSearchError, PeerIntroduction};
    use refineid_rapp_core::ids::PairId;
    use refineid_rapp_core::message::{
        CardPresence, CardReader, CardStatusMessage, CertificateFingerprint,
    };

    /// A synthetic pair identifier.
    const PAIR: PairId = PairId::from_array(*b"synthetic pair 1");

    #[test]
    fn the_watch_clears_only_its_own_lines() {
        assert!(is_watch_status(CARD_TO_READER_STATUS));
        assert!(is_watch_status(CARD_TO_PHONE_STATUS));
        assert!(is_watch_status(CARD_UNCONFIRMED_STATUS));
        assert!(is_watch_status(NO_PAIRING_STATUS));
        assert!(is_watch_status(EARLIER_PAIRING_STATUS));
        assert!(!is_watch_status(CONSENT_SHOWN_STATUS));
    }

    #[test]
    fn only_the_current_handle_owns_the_browser_offer() {
        let candidate = |handle| {
            let (_, finished) = std::sync::mpsc::channel();
            super::Watch { handle, finished }
        };
        let earlier = 1;
        let later = earlier + 1;
        let mut current = None;
        let mut withdrawals = 0;
        assert!(super::claim_watch(&mut current, candidate(earlier), || {
            withdrawals += 1;
        }));
        assert_eq!(withdrawals, 0);
        assert!(super::claim_watch(&mut current, candidate(later), || {
            withdrawals += 1;
        }));
        assert_eq!(withdrawals, 1);
        assert!(!super::claim_watch(
            &mut current,
            candidate(earlier),
            || {
                withdrawals += 1;
            }
        ));
        assert_eq!(withdrawals, 1);
        assert!(!super::owns_offer(current.as_ref(), earlier));
        assert!(super::owns_offer(current.as_ref(), later));
    }

    #[test]
    fn closing_or_revoked_handles_never_return_a_cached_signing_offer() {
        let mut shared = super::Shared {
            phase: Phase::Paired { pair_id: PAIR },
            decision_tx: None,
            end_requested: false,
            paired: None,
            displayed: None,
            card: DisplayedCard::Signing,
            status: None,
        };
        assert_eq!(
            super::handle_state(&shared).displayed_card,
            DisplayedCard::Signing
        );
        shared.end_requested = true;
        assert_eq!(
            super::handle_state(&shared).displayed_card,
            DisplayedCard::Unavailable
        );
        shared.end_requested = false;
        shared.phase = Phase::Revoked;
        let revoked = super::handle_state(&shared);
        assert_eq!(revoked.state, "revoked");
        assert!(revoked.pair_id_hex.is_none());
        assert_eq!(revoked.displayed_card, DisplayedCard::Unavailable);
        shared.phase = Phase::Cancelled;
        assert_eq!(
            super::handle_state(&shared).displayed_card,
            DisplayedCard::Unavailable
        );
    }

    #[test]
    fn the_phones_reader_is_named_only_while_one_is_attached() {
        assert_eq!(
            card_request_status(CardReader::Attached),
            CARD_TO_READER_STATUS
        );
        assert_eq!(
            card_request_status(CardReader::Absent),
            CARD_TO_PHONE_STATUS
        );
    }

    #[test]
    fn no_remote_card_reads_as_no_pairing() {
        let failure = no_remote_card();
        assert_eq!(failure.code, "no_pairing");
        assert_eq!(failure.message, NO_PAIRING_STATUS);
        assert!(!should_report_failure(failure.code));
        assert!(should_report_failure("pairing_store_unavailable"));
    }

    #[test]
    fn state_labels_are_closed() {
        assert_eq!(state_dto(&Phase::Offer).state, "offer");
        assert_eq!(state_dto(&Phase::Denied).state, "denied");
        let mismatch = state_dto(&search_failure_phase(PairingSearchError::VersionMismatch));
        assert_eq!(mismatch.state, "version_mismatch");
        assert!(mismatch.peer.is_none());
        assert_eq!(state_dto(&Phase::Cancelled).state, "cancelled");
        assert_eq!(state_dto(&Phase::Paired { pair_id: PAIR }).state, "paired");
    }

    #[test]
    fn a_search_that_paired_with_no_phone_names_none() {
        let failed = |error| state_dto(&search_failure_phase(error)).message;
        assert_eq!(
            failed(PairingSearchError::NotAccepted).as_deref(),
            Some(CODE_NOT_ACCEPTED_STATUS)
        );
        assert_eq!(
            failed(PairingSearchError::NoneInPairingMode).as_deref(),
            Some(NONE_IN_PAIRING_MODE_STATUS)
        );
        assert_eq!(
            failed(PairingSearchError::Ceremony(PairingError::DeadlineExpired)).as_deref(),
            Some(PAIRING_INCOMPLETE_STATUS)
        );
        assert_eq!(
            state_dto(&search_failure_phase(PairingSearchError::Ceremony(
                PairingError::DeniedLocally
            )))
            .state,
            "denied"
        );
        assert_eq!(
            state_dto(&search_failure_phase(PairingSearchError::Stopped)).state,
            "cancelled"
        );
    }

    #[test]
    fn awaiting_state_carries_the_peer() {
        let dto = state_dto(&Phase::AwaitingConfirmation {
            peer: PeerIntroduction {
                display_name: refineid_rapp::DisplayName::parse("iPhone".to_owned())
                    .expect("a display name"),
                platform: "iOS".to_owned(),
            },
            profiles: vec![ProfileName::CardStatus],
        });
        assert_eq!(dto.state, "awaiting_confirmation");
        let peer = dto.peer.expect("peer present");
        assert_eq!(peer.display_name, "iPhone");
        assert_eq!(peer.profiles, [ProfileName::CardStatus.as_str()]);
    }

    #[test]
    fn granted_profiles_are_registered_names() {
        let granted = format!(
            "[\"{}\", \"{}\"]",
            ProfileName::CardStatus.as_str(),
            ProfileName::Authentication.as_str()
        );
        assert_eq!(
            granted_profiles(&granted).ok(),
            Some(vec![ProfileName::CardStatus, ProfileName::Authentication])
        );
        assert!(granted_profiles("[\"fi.refineid.unknown\"]").is_err());
        assert!(granted_profiles("not json").is_err());
    }

    /// A synthetic authentication certificate: key usage
    /// `digitalSignature`.
    const AUTHENTICATION_CERTIFICATE_DER: &[u8] =
        include_bytes!("../../refineid-rapp-cli/src/mock_cert.der");
    /// A synthetic signature certificate for the same test holder: key
    /// usage `nonRepudiation`.
    const SIGNATURE_CERTIFICATE_DER: &[u8] = include_bytes!("mock_signing_cert.der");
    /// A synthetic certificate for the same test holder whose key usage
    /// asserts both `digitalSignature` and `nonRepudiation`.
    const DUAL_USAGE_CERTIFICATE_DER: &[u8] = include_bytes!("mock_dual_usage_cert.der");

    #[test]
    fn the_holder_line_names_only_the_organization_on_the_selected_subject() {
        use refineid_cms::oid::known;
        use refineid_cms::testkit::{UTF8_STRING, name_of};
        use refineid_cms::x509::Name;

        let label = |organization| {
            let mut attributes = vec![
                (known::SURNAME, UTF8_STRING, "van MÄKI"),
                (known::GIVEN_NAME, UTF8_STRING, "ÕIE  Liis-Anne"),
            ];
            if let Some(company) = organization {
                attributes.push((known::ORGANIZATION_NAME, UTF8_STRING, company));
            }
            let subject = name_of(&attributes);
            super::holder_label(Name::try_from(subject.as_slice()).expect("synthetic subject"))
        };
        assert_eq!(
            label(Some("Esimerkki Oy")).as_deref(),
            Some("van MÄKI ÕIE  Liis-Anne, Esimerkki Oy")
        );
        for absent in [None, Some("  ")] {
            assert_eq!(label(absent).as_deref(), Some("van MÄKI ÕIE  Liis-Anne"));
        }
    }

    #[test]
    fn a_card_without_person_fields_does_not_send_a_common_name_or_identifier_to_winui() {
        let cert = IdentifiedCertificate::parse(AUTHENTICATION_CERTIFICATE_DER)
            .expect("authentication fixture");
        assert!(cert.certificate.view().subject.common_name().is_some());
        assert_eq!(
            serde_json::to_value(IdentityDto::from(&cert)).expect("UI identity"),
            serde_json::json!({ "display_name": null })
        );
    }

    #[test]
    fn the_authentication_certificate_is_chosen_whatever_its_place() {
        for certificates in [
            vec![
                SIGNATURE_CERTIFICATE_DER.to_vec(),
                AUTHENTICATION_CERTIFICATE_DER.to_vec(),
            ],
            vec![
                AUTHENTICATION_CERTIFICATE_DER.to_vec(),
                SIGNATURE_CERTIFICATE_DER.to_vec(),
            ],
        ] {
            let chosen = authentication_certificate(None, certificates);
            assert_eq!(
                chosen.map(|candidate| candidate.certificate),
                OwnedCert::from_der(AUTHENTICATION_CERTIFICATE_DER).ok()
            );
        }
    }

    #[test]
    fn only_a_matching_session_report_reuses_the_identity_certificate() {
        let read = || {
            IdentifiedCertificate::parse(AUTHENTICATION_CERTIFICATE_DER)
                .expect("authentication fixture")
        };
        let id = read().fingerprint;
        let present = |card| {
            Some(CardStatusMessage {
                travel: false,
                card: CardPresence::Present(
                    card,
                    refineid_rapp::RappSigningAvailability::Unavailable,
                    refineid_rapp::RappCardTravel::Unavailable,
                ),
                reader: CardReader::Absent,
            })
        };
        let matched = Offer::from_identity(present(id), read());
        assert_eq!(matched.checked, Some(id));
        assert!(matched.learned.is_some());

        let other = CertificateFingerprint::of_certificate(DUAL_USAGE_CERTIFICATE_DER);
        for report in [None, present(other)] {
            let unmatched = Offer::from_identity(report, read());
            assert!(unmatched.checked.is_none());
            assert!(unmatched.learned.is_none());
        }
    }

    #[test]
    fn display_requires_the_live_card_and_signing_requires_its_offer() {
        let id = CertificateFingerprint::of_certificate(AUTHENTICATION_CERTIFICATE_DER);
        let other = CertificateFingerprint::of_certificate(DUAL_USAGE_CERTIFICATE_DER);
        let present = CardStatusMessage {
            travel: false,
            card: CardPresence::Present(
                id,
                refineid_rapp::RappSigningAvailability::Available,
                refineid_rapp::RappCardTravel::Unavailable,
            ),
            reader: CardReader::Attached,
        };
        let absent = CardStatusMessage {
            travel: false,
            card: CardPresence::Absent,
            reader: CardReader::Attached,
        };
        let state = |report, signing| DisplayedCard::from_session(Some(id), report, signing);
        assert_eq!(state(None, Some(id)), DisplayedCard::Unavailable);
        assert_eq!(state(Some(absent), Some(id)), DisplayedCard::Unavailable);
        assert_eq!(state(Some(present), None), DisplayedCard::Present);
        assert_eq!(state(Some(present), Some(other)), DisplayedCard::Present);
        assert_eq!(state(Some(present), Some(id)), DisplayedCard::Signing);
        assert_eq!(
            DisplayedCard::from_session(Some(other), Some(present), Some(id)),
            DisplayedCard::Unavailable
        );
    }

    #[test]
    fn the_certificate_the_phone_names_is_chosen_whatever_its_place() {
        let card = CardStatusMessage {
            travel: false,
            card: CardPresence::Present(
                CertificateFingerprint::of_certificate(AUTHENTICATION_CERTIFICATE_DER),
                refineid_rapp::RappSigningAvailability::Pin2ChangeRequired,
                refineid_rapp::RappCardTravel::Unavailable,
            ),
            reader: CardReader::Absent,
        };
        for certificates in [
            vec![
                SIGNATURE_CERTIFICATE_DER.to_vec(),
                AUTHENTICATION_CERTIFICATE_DER.to_vec(),
            ],
            vec![
                AUTHENTICATION_CERTIFICATE_DER.to_vec(),
                SIGNATURE_CERTIFICATE_DER.to_vec(),
            ],
        ] {
            let chosen = authentication_certificate(Some(card), certificates);
            assert_eq!(
                chosen.map(|candidate| candidate.certificate),
                OwnedCert::from_der(AUTHENTICATION_CERTIFICATE_DER).ok()
            );
        }
    }

    #[test]
    fn a_signature_certificate_alone_is_not_taken_for_authentication() {
        let chosen = authentication_certificate(None, vec![SIGNATURE_CERTIFICATE_DER.to_vec()]);
        assert!(chosen.is_none());
    }

    #[test]
    fn a_certificate_that_also_asserts_non_repudiation_is_not_chosen() {
        let chosen = authentication_certificate(None, vec![DUAL_USAGE_CERTIFICATE_DER.to_vec()]);
        assert!(chosen.is_none());
        let chosen = authentication_certificate(
            None,
            vec![
                DUAL_USAGE_CERTIFICATE_DER.to_vec(),
                AUTHENTICATION_CERTIFICATE_DER.to_vec(),
            ],
        );
        assert_eq!(
            chosen.map(|candidate| candidate.certificate),
            OwnedCert::from_der(AUTHENTICATION_CERTIFICATE_DER).ok()
        );
    }
}
