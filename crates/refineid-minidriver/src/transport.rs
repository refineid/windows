// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `CardTransport` impl over Windows winscard.dll's `SCardTransmit`.
//!
//! The Card Module API hands the minidriver an already-open
//! `SCARDHANDLE` (and `SCARDCONTEXT`) in `CARD_DATA`. We wrap that
//! into the shared `refineid-apdu` `CardTransport` port so the
//! card-edge logic (cert read, PIN verify, PSO chain) runs unchanged
//! across adapters.
#![expect(
    clippy::redundant_pub_crate,
    reason = "This private transport module still uses pub(crate) for crate-internal ABI plumbing and consistency with sibling modules"
)]

use refineid_apdu::continuation::{ChainError, ResponseChain};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportErrorExt,
    TransportErrorKind, TransportOutcome,
};
#[cfg(test)]
use refineid_atr::AtrError;
use refineid_atr::{Atr, fineid::FineidCardModel};
use refineid_auth::Pin2;
use refineid_pace::{OpenedByCan, PaceSession, SmError, SmTransport};
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops as _};
use refineid_sign::{QualifiedSignSession, QualifiedUnlockError, SignScheme, SigningKey};

use windows_sys::Win32::Security::Credentials::{
    SCARD_READERSTATEW, SCARD_RESET_CARD, SCARD_SHARE_EXCLUSIVE, SCARD_SHARE_SHARED,
    SCARD_STATE_EMPTY, SCARD_STATE_EXCLUSIVE, SCARD_STATE_INUSE, SCARD_STATE_MUTE,
    SCARD_STATE_PRESENT, SCARD_STATE_UNAVAILABLE, SCARD_STATE_UNKNOWN, SCARD_STATE_UNPOWERED,
    SCardGetStatusChangeW, SCardReconnect, SCardStatusW,
};

use crate::apdu_bridge::t0_case3_from_short_case4;

use crate::ffi::{DWORD, SCARD_F_INTERNAL_ERROR, SCARD_W_WRONG_CHV, SCARDHANDLE};

/// Sentinel `SCARDHANDLE` representing an absent or invalidated card handle.
const INVALID_HANDLE: SCARDHANDLE = 0;

/// PC/SC `SCARD_S_SUCCESS`: the winscard call returned no error.
const SCARD_S_SUCCESS: u32 = 0;

/// PC/SC `SCARD_LEAVE_CARD` disposition for `SCardEndTransaction`:
/// release the transaction without resetting or powering down the
/// card.
const SCARD_LEAVE_CARD: u32 = 0;

/// PC/SC `SCARD_ATTR_CURRENT_PROTOCOL_TYPE`: attribute class 8
/// (`SCARD_CLASS_PROTOCOL`) tag `0x0201`, encoded as
/// `(class << 16) | tag`. Read via [`SCardGetAttrib`] to learn the
/// active protocol of the handle the Base CSP opened for us.
pub(crate) const SCARD_ATTR_CURRENT_PROTOCOL_TYPE: u32 = 0x0008_0201;

/// ISO 7816-4 SW1 = `0x6C`: "wrong Le" -- reissue the command with
/// `Le` set to SW2, the exact length the card will return (T=0).
const SW1_WRONG_LE: u8 = 0x6C;

/// Shortest meaningful APDU response: SW1 + SW2 with an empty body.
const MIN_RESPONSE_LEN: usize = 2;

/// Receive-buffer length: the largest extended-APDU response body
/// (`u16::MAX + 1` = 65536 bytes) plus the two trailing status
/// bytes. The card never returns more in a single exchange.
const RECV_BUFFER_LEN: usize = (u16::MAX as usize) + 1 + MIN_RESPONSE_LEN;

// winscard.dll, linked directly: cleaner than routing these few
// symbols through a generated binding crate.
#[link(name = "winscard")]
unsafe extern "system" {
    fn SCardBeginTransaction(h_card: SCARDHANDLE) -> u32;

    fn SCardEndTransaction(h_card: SCARDHANDLE, disposition: u32) -> u32;

    fn SCardTransmit(
        h_card: SCARDHANDLE,
        send_pci: *const u8,
        send_buffer: *const u8,
        send_length: u32,
        recv_pci: *mut u8,
        recv_buffer: *mut u8,
        recv_length: *mut u32,
    ) -> u32;

    /// Read a card/handle attribute (e.g.
    /// [`SCARD_ATTR_CURRENT_PROTOCOL_TYPE`]). Consumed by the
    /// Card Module entry points in `lib.rs`.
    pub(crate) fn SCardGetAttrib(
        h_card: SCARDHANDLE,
        attr_id: u32,
        attr: *mut u8,
        attr_len: *mut u32,
    ) -> u32;
}

/// PC/SC IO request header (`SCARD_IO_REQUEST`). We only need the
/// two header fields; `SCardTransmit` reads the protocol PCI through
/// a pointer to one of the winscard.dll globals below.
#[repr(C)]
struct ScardIoRequest {
    protocol: u32,
    pci_length: u32,
}

// Protocol PCI globals exported by winscard.dll (PC/SC
// `SCARD_PCI_T0` / `SCARD_PCI_T1`). Declared as link-time symbols.
#[link(name = "winscard")]
unsafe extern "system" {
    static g_rgSCardT0Pci: ScardIoRequest;
    static g_rgSCardT1Pci: ScardIoRequest;
}

/// Active card transmission protocol, as reported by PC/SC. The wire
/// values are the `SCARD_PROTOCOL_*` bit flags; we only ever see one
/// of the two character protocols on a live handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScardProtocol {
    /// T=0 (byte-oriented). PC/SC `SCARD_PROTOCOL_T0` = 1.
    T0,
    /// T=1 (block-oriented). PC/SC `SCARD_PROTOCOL_T1` = 2.
    T1,
}

impl ScardProtocol {
    /// PC/SC `SCARD_PROTOCOL_T0`.
    const PCSC_T0: u32 = 1;
    /// PC/SC `SCARD_PROTOCOL_T1`.
    const PCSC_T1: u32 = 2;

    /// Decode the PC/SC protocol word the Base CSP recorded for the
    /// handle. Returns `None` for any value other than the two
    /// character protocols (e.g. `SCARD_PROTOCOL_RAW`), which we do
    /// not drive.
    pub(crate) const fn from_pcsc(value: u32) -> Option<Self> {
        match value {
            Self::PCSC_T0 => Some(Self::T0),
            Self::PCSC_T1 => Some(Self::T1),
            _ => None,
        }
    }

    /// Pointer to the winscard.dll PCI global for this protocol,
    /// as the `*const u8` `SCardTransmit` expects for its send-PCI
    /// argument. Forming the address of an extern static is safe;
    /// only dereferencing would be unsafe, and we never do -- the
    /// pointer is handed straight to winscard.
    fn pci_ptr(self) -> *const u8 {
        match self {
            Self::T0 => (&raw const g_rgSCardT0Pci).cast::<u8>(),
            Self::T1 => (&raw const g_rgSCardT1Pci).cast::<u8>(),
        }
    }
}

/// RAII guard bracketing an APDU sequence in a PC/SC transaction so no
/// other card user interleaves between SELECT / READ / VERIFY / MSE / PSO /
/// GET RESPONSE steps. Ends the transaction on drop.
pub(crate) struct ScardTransaction {
    h_card: SCARDHANDLE,
}

impl ScardTransaction {
    pub(crate) fn begin(h_card: SCARDHANDLE) -> Result<Self, TransportError> {
        // SAFETY: `h_card` is the open handle the Base CSP gave us.
        let rc = unsafe { SCardBeginTransaction(h_card) };
        if rc != SCARD_S_SUCCESS {
            refineid_dev_errors::report!(CardModule, "card transaction not begun", status rc);
            return Err(TransportError::TransactionFailed(rc));
        }
        Ok(Self { h_card })
    }
}

impl Drop for ScardTransaction {
    fn drop(&mut self) {
        // SAFETY: pairs with the successful SCardBeginTransaction.
        unsafe {
            let _ = SCardEndTransaction(self.h_card, SCARD_LEAVE_CARD);
        }
    }
}

/// `CardTransport` over an open winscard.dll handle. Owned exclusively by
/// the Card Module context (not `Clone`) so no handle alias can send
/// out-of-band APDUs while a sealed `QualifiedSignSession` is active.
pub(crate) struct WinScardTransport {
    /// Open card handle from `CARD_DATA`.
    pub(crate) h_card: SCARDHANDLE,
    /// Raw ATR bytes from `CARD_DATA`, parsed on demand in [`Self::atr`].
    pub(crate) atr: Vec<u8>,
    /// Active transmission protocol of `h_card`.
    pub(crate) protocol: ScardProtocol,
}

/// The Card Module transport for one acquired context (local cards only;
/// Windows STPA W-R-1).
///
/// Contact cards use `Plain`. A contactless card that was primed by the
/// settings app uses `Protected` for the entire context so certificate reads,
/// PIN verification, and signatures all share one PACE secure-messaging SSC.
pub(crate) enum CardSessionTransport {
    /// Direct ISO 7816 transmission for a contact card.
    Plain(WinScardTransport),
    /// PACE secure messaging over a contactless PC/SC handle.
    Protected {
        /// Active `refineid-pace` secure-messaging channel.
        transport: SmTransport<WinScardTransport, OpenedByCan>,
        /// Active PC/SC handle associated with `transport`.
        h_card: SCARDHANDLE,
        /// Raw ATR bytes captured from `CARD_DATA`.
        atr: Vec<u8>,
        /// Active PC/SC transmission protocol.
        protocol: ScardProtocol,
        /// Physical card chip serial once read inside PACE, used to look up
        /// the card's personal CAN by physical card rather than ATR family.
        chip_serial: Option<Vec<u8>>,
    },
}

impl CardSessionTransport {
    /// Adopt a direct contact transport.
    pub(crate) const fn plain(transport: WinScardTransport) -> Self {
        Self::Plain(transport)
    }

    /// Adopt a transport and its freshly established PACE session.
    pub(crate) fn protected(
        transport: WinScardTransport,
        session: PaceSession<OpenedByCan>,
    ) -> Self {
        let h_card = transport.h_card;
        let atr = transport.atr.clone();
        let protocol = transport.protocol;
        Self::Protected {
            transport: SmTransport::new(transport, session),
            h_card,
            atr,
            protocol,
            chip_serial: None,
        }
    }

    /// Record the physical card's chip serial read inside PACE.
    pub(crate) fn set_chip_serial(&mut self, serial: Vec<u8>) {
        if let Self::Protected { chip_serial, .. } = self {
            *chip_serial = Some(serial);
        }
    }

    /// Physical card chip serial when known on a protected contactless transport.
    pub(crate) fn chip_serial(&self) -> Option<&[u8]> {
        match self {
            Self::Plain(_) => None,
            Self::Protected { chip_serial, .. } => chip_serial.as_deref(),
        }
    }

    /// Whether every application command is currently PACE-protected.
    pub(crate) const fn is_protected(&self) -> bool {
        matches!(self, Self::Protected { .. })
    }

    /// Update the active handle of a plain contact transport after Windows
    /// reconnected the card.
    pub(crate) const fn set_plain_h_card(&mut self, live_h_card: SCARDHANDLE) {
        if let Self::Plain(transport) = self {
            transport.h_card = live_h_card;
        }
    }

    /// Clear the cached PC/SC handle after observing an invalid/disconnected
    /// handle so a later reuse of the same numeric handle value must go
    /// through full handle refresh (including PACE re-establishment).
    pub(crate) const fn invalidate_h_card(&mut self) {
        match self {
            Self::Plain(transport) => transport.h_card = INVALID_HANDLE,
            Self::Protected { h_card, .. } => *h_card = INVALID_HANDLE,
        }
    }

    /// Refresh a protected contactless session after Windows changed the card
    /// handle: runs `open_pace` on a fresh raw transport for `live_h_card` and
    /// installs the replacement `SmTransport` only if PACE succeeds.
    pub(crate) fn refresh_protected<E>(
        &mut self,
        live_h_card: SCARDHANDLE,
        open_pace: impl FnOnce(&mut WinScardTransport) -> Result<PaceSession<OpenedByCan>, E>,
    ) -> Result<(), E> {
        let Self::Protected {
            atr,
            protocol,
            chip_serial,
            ..
        } = self
        else {
            return Ok(());
        };
        let preserved_serial = chip_serial.clone();
        let mut raw = WinScardTransport {
            h_card: live_h_card,
            atr: atr.clone(),
            protocol: *protocol,
        };
        let session = open_pace(&mut raw)?;
        let mut refreshed = Self::protected(raw, session);
        if let Some(serial) = preserved_serial {
            refreshed.set_chip_serial(serial);
        }
        *self = refreshed;
        Ok(())
    }

    /// Active PC/SC handle.
    pub(crate) const fn h_card(&self) -> SCARDHANDLE {
        match self {
            Self::Plain(transport) => transport.h_card,
            Self::Protected { h_card, .. } => *h_card,
        }
    }

    /// Raw ATR bytes captured from `CARD_DATA`.
    pub(crate) fn atr_bytes(&self) -> &[u8] {
        match self {
            Self::Plain(transport) => &transport.atr,
            Self::Protected { atr, .. } => atr,
        }
    }

    /// Parsed ATR from `CARD_DATA`.
    #[cfg(test)]
    pub(crate) fn atr(&self) -> Result<Atr, AtrError> {
        Atr::new(self.atr_bytes())
    }
}

/// Read-only metadata snapshot retained beside a sealed
/// [`QualifiedSignSession`] so handle-refresh and transport-kind queries
/// never need access to the sealed inner transport.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QualifiedSessionMeta {
    pub(crate) h_card: SCARDHANDLE,
}

/// Why [`CardSessionSlot::open_qualified`] did not seal a qualified session.
pub(crate) enum QualifiedOpenFailure {
    /// Card-level or PIN 2 unlock failure returned by `refineid-sign`.
    Unlock(QualifiedUnlockError<CardSessionTransportError>),
    /// Slot was in an unusable transient state (fail-closed).
    SessionUnavailable,
}

/// Per-context transport slot: either idle (`CardSessionTransport`) or
/// sealed inside a single-use [`QualifiedSignSession`] after PIN 2
/// verification.
pub(crate) enum CardSessionSlot {
    /// No pending qualified-signing session.
    Idle(CardSessionTransport),
    /// Sealed after a card-accepted Signature PIN 2 VERIFY (in `DF.ESIGN` on
    /// organizational cards) until consumed by one qualified signature or
    /// explicitly disarmed.
    ///
    /// Note on PC/SC transaction lifetime: the Windows Card Module ABI splits
    /// PIN verification (`CardAuthenticateEx`) and signing (`CardSignData`)
    /// into separate FFI calls owned by the Base CSP/KSP. Leaving an unmatched
    /// `SCardBeginTransaction` across FFI return would deadlock the Base CSP
    /// or leak an exclusive reader lock if the caller cancels after PIN entry,
    /// while caching PIN 2 in memory is forbidden by policy. Instead, each FFI
    /// entry point holds a transaction across its own multi-APDU sequence, and
    /// any intervening card reset, handle change, or DF change fails closed on
    /// the card while `sign_qualified_once` consumes this session unconditionally.
    QualifiedVerified {
        session: QualifiedSignSession<CardSessionTransport>,
        meta: QualifiedSessionMeta,
    },
    /// Transient placeholder while a fallible ownership transition owns the
    /// transport; never left behind on any normal return path.
    Transitioning,
}

impl CardSessionSlot {
    /// Wrap a freshly constructed [`CardSessionTransport`] with no pending
    /// PIN 2 verification.
    pub(crate) const fn idle(transport: CardSessionTransport) -> Self {
        Self::Idle(transport)
    }

    /// Whether a local Signature PIN 2 session is currently armed for one
    /// qualified signature.
    pub(crate) const fn is_qualified_verified(&self) -> bool {
        matches!(self, Self::QualifiedVerified { .. })
    }

    /// Active PC/SC handle associated with this session.
    pub(crate) const fn h_card(&self) -> SCARDHANDLE {
        match self {
            Self::Idle(transport) => transport.h_card(),
            Self::QualifiedVerified { meta, .. } => meta.h_card,
            Self::Transitioning => 0,
        }
    }

    /// Discard any pending Rust-side [`QualifiedSignSession`] capability and
    /// return mutable access to the underlying [`CardSessionTransport`].
    pub(crate) fn disarm_qualified(&mut self) -> Result<&mut CardSessionTransport, DWORD> {
        if matches!(self, Self::QualifiedVerified { .. }) {
            let prev = core::mem::replace(self, Self::Transitioning);
            if let Self::QualifiedVerified { session, .. } = prev {
                *self = Self::Idle(session.into_transport());
            }
        }
        match self {
            Self::Idle(transport) => Ok(transport),
            Self::QualifiedVerified { .. } | Self::Transitioning => Err(SCARD_F_INTERNAL_ERROR),
        }
    }

    /// Disarm any pending [`QualifiedSignSession`] and clear the cached PC/SC
    /// handle after observing a disconnect or invalid handle.
    pub(crate) fn invalidate_handle(&mut self) {
        if let Ok(tx) = self.disarm_qualified() {
            tx.invalidate_h_card();
        }
    }

    /// Verify Signature PIN 2 and seal the transport into a single-use
    /// [`QualifiedSignSession`]. On any error, the transport is returned to
    /// [`Self::Idle`].
    pub(crate) fn open_qualified(
        &mut self,
        scheme: SignScheme,
        pin2: Pin2,
    ) -> Result<(), QualifiedOpenFailure> {
        let _ = self.disarm_qualified();
        let prev = core::mem::replace(self, Self::Transitioning);
        let Self::Idle(transport) = prev else {
            return Err(QualifiedOpenFailure::SessionUnavailable);
        };
        let meta = QualifiedSessionMeta {
            h_card: transport.h_card(),
        };
        match QualifiedSignSession::open(transport, scheme, pin2) {
            Ok(session) => {
                *self = Self::QualifiedVerified { session, meta };
                Ok(())
            }
            Err((transport, error)) => {
                *self = Self::Idle(transport);
                Err(QualifiedOpenFailure::Unlock(error))
            }
        }
    }

    /// Consume the armed [`QualifiedSignSession`] for at most one qualified
    /// signature and return the transport to [`Self::Idle`].
    pub(crate) fn sign_qualified_once<R>(
        &mut self,
        sign: impl FnOnce(SigningKey<'_, CardSessionTransport>) -> R,
    ) -> Result<R, DWORD> {
        if !matches!(self, Self::QualifiedVerified { .. }) {
            return Err(SCARD_W_WRONG_CHV);
        }
        let prev = core::mem::replace(self, Self::Transitioning);
        let Self::QualifiedVerified { session, .. } = prev else {
            return Err(SCARD_F_INTERNAL_ERROR);
        };
        let (transport, result) = session.sign_once(sign);
        *self = Self::Idle(transport);
        Ok(result)
    }
}

/// Failure from either the direct PC/SC path, its PACE SM wrapper, or remote card.
#[derive(Debug)]
pub(crate) enum CardSessionTransportError {
    /// Direct PC/SC failure.
    Plain(TransportError),
    /// Secure-messaging or underlying PC/SC failure.
    Protected(SmError<TransportError>),
}

impl core::fmt::Display for CardSessionTransportError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Plain(error) => write!(formatter, "{error}"),
            Self::Protected(error) => write!(formatter, "{error}"),
        }
    }
}

impl core::error::Error for CardSessionTransportError {}

impl TransportErrorExt for CardSessionTransportError {
    fn kind(&self) -> TransportErrorKind {
        match self {
            Self::Plain(error) => error.kind(),
            Self::Protected(error) => error.kind(),
        }
    }
}

/// winscard.dll transport faults, classified into the shared
/// [`TransportErrorKind`] vocabulary via [`TransportErrorExt`].
#[derive(Debug)]
pub(crate) enum TransportError {
    /// `SCardTransmit` returned a non-success PC/SC code.
    ApduFailed(u32),
    /// `SCardBeginTransaction` returned a non-success PC/SC code.
    TransactionFailed(u32),
    /// An APDU was longer than `u32`, which `SCardTransmit` cannot
    /// express. Unreachable in practice (APDUs are kilobytes), but
    /// the conversion is fallible so we surface it instead of
    /// truncating.
    ApduTooLong(usize),
    /// A `61xx` chain returned no data while asking for another hop.
    ChainStalled,
    /// A `61xx` chain exceeded the extended response body ceiling.
    ChainTooLong,
    /// A `61xx` chain exceeded its defensive continuation ceiling.
    ChainIterationLimit,
}

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ApduFailed(rc) => write!(f, "SCardTransmit failed: {rc:#010X}"),
            Self::TransactionFailed(rc) => {
                write!(f, "SCardBeginTransaction failed: {rc:#010X}")
            }
            Self::ApduTooLong(len) => write!(f, "APDU too long for SCardTransmit: {len} bytes"),
            Self::ChainStalled => write!(f, "61xx GET RESPONSE chain made no progress"),
            Self::ChainTooLong => write!(f, "61xx GET RESPONSE chain exceeded 64 KiB"),
            Self::ChainIterationLimit => {
                write!(f, "61xx GET RESPONSE chain exceeded iteration limit")
            }
        }
    }
}

impl core::error::Error for TransportError {}

impl TransportErrorExt for TransportError {
    fn kind(&self) -> TransportErrorKind {
        // Every winscard fault is opaque at this layer; the PC/SC
        // return code in `Display` carries the detail.
        TransportErrorKind::Backend
    }
}

/// A fresh contact channel, before any document or PIN session exists.
/// Only an exact contact ATR can select the Cosmo X startup path.
pub(crate) enum ContactStartup {
    CosmoX,
    Standard,
}

impl ContactStartup {
    fn classify(atr: &[u8]) -> Self {
        match Atr::new(atr)
            .ok()
            .as_ref()
            .and_then(FineidCardModel::from_exact_atr)
        {
            Some(FineidCardModel::IdemiaCosmoX) => Self::CosmoX,
            _ => Self::Standard,
        }
    }

    /// Only a rejection of the initial public application SELECT can
    /// request one warm reset. Never repeat a file read or a PIN command.
    pub(crate) fn prepare(
        card: &mut WinScardTransport,
        context: crate::ffi::SCARDCONTEXT,
    ) -> Result<Self, DWORD> {
        let startup = Self::classify(&card.atr);
        if matches!(startup, Self::CosmoX) {
            Self::after_cosmo_select(&card.select_pkcs15_application(), || {
                card.warm_start_cosmo(context)
            })?;
        }
        Ok(startup)
    }

    fn after_cosmo_select(
        selection: &Result<(), Pkcs15Error<TransportError>>,
        warm_start: impl FnOnce() -> Result<(), DWORD>,
    ) -> Result<(), DWORD> {
        match selection {
            Ok(()) => Ok(()),
            Err(Pkcs15Error::Status(refineid_apdu::StatusWord::WrongParametersP1P2)) => {
                warm_start()
            }
            Err(_) => Err(crate::ffi::SCARD_E_COMM_DATA_LOST),
        }
    }
}

/// Exclusive sessions can also report INUSE. Never downgrade them on reset.
#[derive(Debug, PartialEq, Eq)]
enum CardSharing {
    Shared,
    Exclusive,
}

impl CardSharing {
    fn from_state(state: DWORD) -> Result<Self, DWORD> {
        const INVALID: DWORD = SCARD_STATE_UNKNOWN
            | SCARD_STATE_UNAVAILABLE
            | SCARD_STATE_EMPTY
            | SCARD_STATE_MUTE
            | SCARD_STATE_UNPOWERED;
        if state & (INVALID | SCARD_STATE_PRESENT) != SCARD_STATE_PRESENT {
            return Err(crate::ffi::SCARD_W_RESET_CARD);
        }
        if state & SCARD_STATE_EXCLUSIVE != 0 {
            Ok(Self::Exclusive)
        } else if state & SCARD_STATE_INUSE != 0 {
            Ok(Self::Shared)
        } else {
            Err(crate::ffi::SCARD_E_COMM_DATA_LOST)
        }
    }

    fn mode(&self) -> DWORD {
        match self {
            Self::Shared => SCARD_SHARE_SHARED,
            Self::Exclusive => SCARD_SHARE_EXCLUSIVE,
        }
    }
}

impl WinScardTransport {
    /// Windows drops the transaction on reconnect. Restore the caller's
    /// transaction (Smart Card Minidriver Overview, Transaction Management)
    /// before checking the channel. The caller ends it after the entry point.
    /// No earlier identity, readiness or authentication survives this point.
    fn warm_start_cosmo(&mut self, context: crate::ffi::SCARDCONTEXT) -> Result<(), DWORD> {
        if self.protocol != ScardProtocol::T1 {
            return Err(crate::ffi::SCARD_E_COMM_DATA_LOST);
        }
        let sharing = self.contact_sharing(context)?;
        crate::with_pin_safety(crate::PinSafetyCache::clear_positive)?;
        let mut active = 0;
        // SAFETY: the live handle belongs to the acquiring CSP. The active
        // protocol output is writable for the duration of this call.
        let status = unsafe {
            SCardReconnect(
                self.h_card,
                sharing.mode(),
                ScardProtocol::PCSC_T1,
                SCARD_RESET_CARD,
                &raw mut active,
            )
        }
        .cast_unsigned();
        if status != SCARD_S_SUCCESS {
            return Err(status);
        }
        // SAFETY: the reconnect succeeded on this same handle.
        let status = unsafe { SCardBeginTransaction(self.h_card) };
        if status != SCARD_S_SUCCESS {
            return Err(status);
        }
        if ScardProtocol::from_pcsc(active) != Some(self.protocol) {
            return Err(crate::ffi::SCARD_W_RESET_CARD);
        }
        if self.contact_sharing(context)? != sharing {
            return Err(crate::ffi::SCARD_W_RESET_CARD);
        }
        Ok(())
    }

    fn contact_sharing(&self, context: crate::ffi::SCARDCONTEXT) -> Result<CardSharing, DWORD> {
        let (_, state) = self.reader_state(context)?;
        CardSharing::from_state(state)
    }

    pub(crate) fn reader_state(
        &self,
        context: crate::ffi::SCARDCONTEXT,
    ) -> Result<(String, DWORD), DWORD> {
        const READER_NAME_UNITS: usize = 512;
        const POLL: DWORD = 0;
        const ONE_READER: DWORD = 1;
        let mut names = [0_u16; READER_NAME_UNITS];
        let mut active = 0;
        let mut length = DWORD::try_from(names.len()).map_err(|_| SCARD_F_INTERNAL_ERROR)?;
        // SAFETY: length covers the UTF-16 output buffer and active is
        // writable. The state and ATR fields are optional.
        let status = unsafe {
            SCardStatusW(
                self.h_card,
                names.as_mut_ptr(),
                &raw mut length,
                core::ptr::null_mut(),
                &raw mut active,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        }
        .cast_unsigned();
        if status != SCARD_S_SUCCESS {
            return Err(status);
        }
        if ScardProtocol::from_pcsc(active) != Some(self.protocol)
            || names[0] == 0
            || !names.contains(&0)
        {
            return Err(crate::ffi::SCARD_E_COMM_DATA_LOST);
        }
        let mut state = SCARD_READERSTATEW {
            szReader: names.as_ptr(),
            ..Default::default()
        };
        // SAFETY: one writable reader state refers to the first terminated
        // reader name from this handle. No inventory-wide reader selection.
        let status = unsafe { SCardGetStatusChangeW(context, POLL, &raw mut state, ONE_READER) }
            .cast_unsigned();
        if status != SCARD_S_SUCCESS {
            return Err(status);
        }
        CardSharing::from_state(state.dwEventState)?;
        if state.rgbAtr.get(..state.cbAtr as usize) != Some(self.atr.as_slice()) {
            return Err(crate::ffi::SCARD_W_RESET_CARD);
        }
        let end = names
            .iter()
            .position(|unit| *unit == 0)
            .ok_or(crate::ffi::SCARD_E_COMM_DATA_LOST)?;
        let reader =
            String::from_utf16(&names[..end]).map_err(|_| crate::ffi::SCARD_E_COMM_DATA_LOST)?;
        Ok((reader, state.dwEventState))
    }

    /// One raw `SCardTransmit`. Returns the response body (status
    /// bytes split off) plus SW1/SW2, or `None` if the card returned
    /// fewer than two bytes (a protocol desync the caller maps to
    /// [`TransportOutcome::ProtocolDesync`]).
    fn raw_transmit_wire(&self, wire: &[u8]) -> Result<Option<(Vec<u8>, u8, u8)>, TransportError> {
        let send_length = u32::try_from(wire.len())
            .map_err(|_ignored| TransportError::ApduTooLong(wire.len()))?;

        let mut buf = vec![0_u8; RECV_BUFFER_LEN];
        let mut buf_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);

        // SAFETY: `h_card` is the open handle; `pci_ptr` points at a
        // winscard PCI global; the send/recv buffers are valid for
        // the lengths we pass; `buf_len` is updated in place.
        let rc = unsafe {
            SCardTransmit(
                self.h_card,
                self.protocol.pci_ptr(),
                wire.as_ptr(),
                send_length,
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                &raw mut buf_len,
            )
        };
        if rc != SCARD_S_SUCCESS {
            refineid_dev_errors::report!(CardModule, "card transmit failed", status rc);
            return Err(TransportError::ApduFailed(rc));
        }

        let received = usize::try_from(buf_len).unwrap_or(buf.len()).min(buf.len());
        buf.truncate(received);
        if buf.len() < MIN_RESPONSE_LEN {
            return Ok(None);
        }
        let Some(sw2) = buf.pop() else {
            return Ok(None);
        };
        let Some(sw1) = buf.pop() else {
            return Ok(None);
        };
        Ok(Some((buf, sw1, sw2)))
    }

    /// Parsed ATR from `CARD_DATA`.
    #[cfg(test)]
    pub(crate) fn atr(&self) -> Result<Atr, AtrError> {
        Atr::new(&self.atr)
    }

    /// Complete a response on either T=0 or T=1 under the original transaction.
    /// No command other than GET RESPONSE is available to the continuation.
    fn finish_response(&self, first: ResponseApdu) -> Result<TransportOutcome, TransportError> {
        finish_response_with(first, |command| self.raw_transmit_wire(command.as_bytes()))
    }
}

fn chain_error(error: ChainError) -> TransportError {
    match error {
        ChainError::Stalled => TransportError::ChainStalled,
        ChainError::IterationLimit => TransportError::ChainIterationLimit,
        ChainError::TooLong => TransportError::ChainTooLong,
    }
}

fn finish_response_with(
    first: ResponseApdu,
    mut fetch: impl FnMut(&CommandApdu) -> Result<Option<(Vec<u8>, u8, u8)>, TransportError>,
) -> Result<TransportOutcome, TransportError> {
    let mut chain = ResponseChain::start(first).map_err(chain_error)?;
    loop {
        match chain {
            ResponseChain::Complete(reply) => return Ok(TransportOutcome::Response(reply)),
            ResponseChain::More(pending) => {
                let Some((body, sw1, sw2)) = fetch(&pending.command())? else {
                    return Ok(TransportOutcome::ProtocolDesync);
                };
                chain = pending
                    .append(ResponseApdu { body, sw1, sw2 })
                    .map_err(chain_error)?;
            }
        }
    }
}

impl CardTransport for WinScardTransport {
    type Error = TransportError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let _transaction = ScardTransaction::begin(self.h_card)?;

        let bytes = command.as_bytes();
        let t0_stripped = if self.protocol == ScardProtocol::T0 {
            t0_case3_from_short_case4(bytes)
        } else {
            None
        };
        let wire = t0_stripped.as_deref().unwrap_or(bytes);

        let Some((mut body, mut sw1, mut sw2)) = self.raw_transmit_wire(wire)? else {
            return Ok(TransportOutcome::ProtocolDesync);
        };

        // Only builder-proven read-only case-2 commands permit one
        // corrected retry.
        if self.protocol == ScardProtocol::T0
            && sw1 == SW1_WRONG_LE
            && let Some(retry_apdu) = command.corrected_wrong_le(sw2)
        {
            let Some((retry_body, retry_sw1, retry_sw2)) =
                self.raw_transmit_wire(retry_apdu.as_bytes())?
            else {
                return Ok(TransportOutcome::ProtocolDesync);
            };
            body = retry_body;
            sw1 = retry_sw1;
            sw2 = retry_sw2;
        }

        self.finish_response(ResponseApdu { body, sw1, sw2 })
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        let _transaction = ScardTransaction::begin(self.h_card)?;

        // Send the exposed credential wire bytes exactly once: no 6Cxx retry,
        // no retention, and any T=0 scratch copy is zeroized before return.
        let raw_outcome = command.expose_wire(|wire| {
            if self.protocol == ScardProtocol::T0
                && let Some(stripped) = t0_case3_from_short_case4(wire)
            {
                let stripped = zeroize::Zeroizing::new(stripped);
                self.raw_transmit_wire(stripped.as_slice())
            } else {
                self.raw_transmit_wire(wire)
            }
        });

        let Some((body, sw1, sw2)) = raw_outcome? else {
            return Ok(TransportOutcome::ProtocolDesync);
        };

        self.finish_response(ResponseApdu { body, sw1, sw2 })
    }
}

impl CardTransport for CardSessionTransport {
    type Error = CardSessionTransportError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        match self {
            Self::Plain(transport) => CardTransport::transmit(transport, command)
                .map_err(CardSessionTransportError::Plain),
            Self::Protected { transport, .. } => CardTransport::transmit(transport, command)
                .map_err(CardSessionTransportError::Protected),
        }
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        match self {
            Self::Plain(transport) => transport
                .transmit_credential(command)
                .map_err(CardSessionTransportError::Plain),
            Self::Protected { transport, .. } => transport
                .transmit_credential(command)
                .map_err(CardSessionTransportError::Protected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CardSessionTransport, ScardProtocol, WinScardTransport};

    /// FINEID S4-1 v3.1 contact ATR for unit tests.
    const SAMPLE_FINEID_ATR: [u8; 20] = [
        0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x04, 0x02, 0x1B, 0x12,
        0x00, 0xF6, 0x82, 0x90, 0x00,
    ];

    #[test]
    fn organizational_rsa_signature_fetches_only_the_advertised_remainder() {
        const FIRST: usize = 256;
        const LAST: u8 = 128;
        const MORE: u8 = 0x61;
        const SUCCESS: u8 = 0x90;
        let mut calls = 0;
        let reply = super::finish_response_with(
            refineid_apdu::ResponseApdu {
                body: vec![0; FIRST],
                sw1: MORE,
                sw2: LAST,
            },
            |next| {
                calls += 1;
                let expected = refineid_apdu::iso7816::GetResponse {
                    class: refineid_apdu::ApduClass::Plain,
                    le: LAST,
                }
                .into_apdu();
                assert_eq!(next.as_bytes(), expected.as_bytes());
                Ok(Some((vec![1; usize::from(LAST)], SUCCESS, 0)))
            },
        )
        .expect("complete a T=1 signature");
        let refineid_apdu::TransportOutcome::Response(response) = reply else {
            panic!("missing signature")
        };
        assert_eq!(calls, 1);
        assert!(response.is_ok());
        assert_eq!(response.body.len(), FIRST + usize::from(LAST));
        assert_eq!(response.body[FIRST], 1);
    }

    #[test]
    fn reconnect_preserves_exclusive_access_and_rejects_an_ambiguous_reader() {
        use super::{
            CardSharing, SCARD_STATE_EMPTY, SCARD_STATE_EXCLUSIVE, SCARD_STATE_INUSE,
            SCARD_STATE_PRESENT,
        };
        let shared = SCARD_STATE_PRESENT | SCARD_STATE_INUSE;
        assert_eq!(CardSharing::from_state(shared), Ok(CardSharing::Shared));
        assert_eq!(
            CardSharing::from_state(shared | SCARD_STATE_EXCLUSIVE),
            Ok(CardSharing::Exclusive)
        );
        assert!(CardSharing::from_state(SCARD_STATE_PRESENT).is_err());
        assert!(CardSharing::from_state(shared | SCARD_STATE_EMPTY).is_err());
    }

    #[test]
    fn only_a_cold_cosmo_selection_refusal_can_request_recovery() {
        use super::{ContactStartup, Pkcs15Error};
        use crate::ffi::{SCARD_E_COMM_DATA_LOST, SCARD_W_REMOVED_CARD};
        use refineid_apdu::StatusWord;
        assert_eq!(
            ContactStartup::after_cosmo_select(&Ok(()), || panic!("already selected")),
            Ok(())
        );
        for refusal in [
            StatusWord::SecurityNotSatisfied,
            StatusWord::SmDataObjectsIncorrect,
            StatusWord::FileNotFound,
        ] {
            assert_eq!(
                ContactStartup::after_cosmo_select(&Err(Pkcs15Error::Status(refusal)), || panic!(
                    "terminal status"
                )),
                Err(SCARD_E_COMM_DATA_LOST)
            );
        }
        assert_eq!(
            ContactStartup::after_cosmo_select(
                &Err(Pkcs15Error::Status(StatusWord::WrongParametersP1P2)),
                || Err(SCARD_W_REMOVED_CARD)
            ),
            Err(SCARD_W_REMOVED_CARD)
        );
    }

    #[test]
    fn only_a_complete_cosmo_contact_atr_selects_the_startup_path() {
        use super::{ContactStartup, FineidCardModel};
        let atr = FineidCardModel::IdemiaCosmoX
            .contact_atrs()
            .remove(0)
            .to_wire_bytes();
        assert!(matches!(
            ContactStartup::classify(&atr),
            ContactStartup::CosmoX
        ));
        assert!(matches!(
            ContactStartup::classify(&atr[1..]),
            ContactStartup::Standard
        ));
        assert!(matches!(
            ContactStartup::classify(&SAMPLE_FINEID_ATR),
            ContactStartup::Standard
        ));
    }

    #[test]
    fn card_atr_survives_both_transport_layers() {
        let transport = WinScardTransport {
            h_card: Default::default(),
            atr: SAMPLE_FINEID_ATR.to_vec(),
            protocol: ScardProtocol::T0,
        };
        assert_eq!(
            transport.atr().expect("sample ATR parses").to_wire_bytes(),
            SAMPLE_FINEID_ATR
        );
        let session = CardSessionTransport::plain(transport);
        assert_eq!(
            session.atr().expect("session ATR parses").to_wire_bytes(),
            SAMPLE_FINEID_ATR
        );
    }
}
