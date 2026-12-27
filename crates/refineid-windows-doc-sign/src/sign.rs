// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Signing one document: with the card in a reader attached to this
//! computer under the PIN 2 the user typed, or, when no reader holds a
//! card, on the paired phone, which asks for PIN 2 itself.
//!
//! Both paths are core's: `service::reader::sign` drives the card
//! session, `remote::sign_on_phone` the phone through [`crate::phone`],
//! and both finish the document the same way: a signature timestamp
//! from the default authority, the chain and revocation material, an
//! archive timestamp, and for a PDF the round verification seal in the
//! user's interface language. The output is created in the PDF staging
//! directory when `WinUI` will ask for a destination, otherwise beside the input,
//! under core's signed-document name, which carries the signature's
//! best signature time; an existing file is never replaced.

use core::fmt;
use core::time::Duration;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use refineid_doc_sign::cades::SigningTime;
use refineid_doc_sign::document::Format;
use refineid_doc_sign::identity::ChipSerial;
use refineid_doc_sign::pades::{SignatureMetadata, StampLanguage, VisibleSignature};
use refineid_doc_sign::pin::{CardPin, PinEntryError, PinRole, PinSource};
use refineid_doc_sign::remote::PhoneSignOptions;
pub use refineid_doc_sign::service::reader::ReaderSignError;
use refineid_doc_sign::service::reader::SignOptions;
use refineid_doc_sign::service::{
    DEFAULT_TIMESTAMP_AUTHORITY, DocumentRequest, SignErrorKind, SignOutput, SignReport, SignSlot,
    SigningBuild,
};
use refineid_doc_sign::signed_name::PendingSignedName;
use refineid_doc_sign::x509::DateTime;
use refineid_pace::Can;
use refineid_pcsc::PcscBackend;

use crate::phone::{PhoneSignFailure, SigningSource};

/// Minimum spacing between timestamp requests for separate documents
/// (Sectigo fair-use policy: at least 15 seconds between items).
pub const TSA_PER_DOCUMENT_SPACING: Duration = Duration::from_secs(15);

/// Process-wide per-document timestamp spacing state.
#[derive(Debug, Default)]
struct TsaSpacing {
    last_completed: Option<Instant>,
}

impl TsaSpacing {
    /// Returns how long the caller must wait before issuing the next
    /// document's timestamp request so consecutive documents are spaced by at
    /// least [`TSA_PER_DOCUMENT_SPACING`].
    fn wait_needed(&self, now: Instant) -> Duration {
        self.last_completed.map_or(Duration::ZERO, |last| {
            TSA_PER_DOCUMENT_SPACING.saturating_sub(now.saturating_duration_since(last))
        })
    }

    /// Records the instant a document signing finished its timestamping.
    const fn record_completed(&mut self, completed_at: Instant) {
        self.last_completed = Some(completed_at);
    }
}

/// Process-wide guard enforcing [`TSA_PER_DOCUMENT_SPACING`] across
/// consecutive calls to [`sign`].
static TSA_SPACING: Mutex<TsaSpacing> = Mutex::new(TsaSpacing {
    last_completed: None,
});

/// Waits until [`TSA_PER_DOCUMENT_SPACING`] has elapsed since the previous
/// signed document finished timestamping.
fn wait_for_tsa_spacing() {
    let delay = {
        let state = TSA_SPACING.lock().unwrap_or_else(PoisonError::into_inner);
        state.wait_needed(Instant::now())
    };
    if !delay.is_zero() {
        std::thread::sleep(delay);
    }
}

/// Records completion of one document signing for subsequent calls to
/// [`wait_for_tsa_spacing`].
fn record_tsa_completion() {
    let mut state = TSA_SPACING.lock().unwrap_or_else(PoisonError::into_inner);
    state.record_completed(Instant::now());
}

/// A folder reserved for a `WinUI` PDF save. It changes only the directory of
/// Core's suggested name. Both readers still sign the original file.
#[derive(Debug)]
pub struct PdfStagingFolder(PathBuf);

impl PdfStagingFolder {
    /// A relative folder could redirect output if a file dialog changes the
    /// working directory.
    #[must_use]
    pub fn new(folder: PathBuf) -> Option<Self> {
        (folder.is_absolute() && folder.is_dir()).then_some(Self(folder))
    }

    fn location(&self, input: &std::path::Path) -> PathBuf {
        // Even an unreadable input with no basename must stay under this folder.
        self.0.join(
            input
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new("document.pdf")),
        )
    }
}

/// Only PDFs have an intermediate, user-selectable destination.
#[derive(Debug)]
pub enum DocumentOutput {
    /// Write Core's timestamped name next to the first input.
    BesideSource(Format),
    /// Return a completed PDF to the desktop save dialog.
    StagedPdf(PdfStagingFolder),
}

impl DocumentOutput {
    /// The format to sign, determined by the output choice.
    #[must_use]
    pub const fn format(&self) -> Format {
        match self {
            Self::BesideSource(format) => *format,
            Self::StagedPdf(_) => Format::Pades,
        }
    }
}

/// One signing request, as the user asked for it: a single document or an
/// `ASiC-E` container holding `input` plus `additional_inputs`.
#[derive(Debug)]
pub struct DocumentSignRequest {
    /// The primary file to sign.
    pub input: PathBuf,
    /// Additional files packaged into the same `ASiC-E` container (`PAdES`
    /// signs one PDF per request).
    pub additional_inputs: Vec<PathBuf>,
    /// The signed PDF with its seal, or an `ASiC-E` container.
    pub output: DocumentOutput,
    /// The reason recorded in a PDF signature, when the user gave one.
    pub reason: Option<String>,
    /// The language of the seal on a PDF: the user's interface language.
    pub stamp_language: StampLanguage,
    /// Exact PC/SC reader filter when targeting a specific local reader.
    pub reader_filter: Option<String>,
    /// Stored or prompted CAN for contactless PACE signing.
    pub can: Option<Can>,
    /// Card serial displayed to the user, enforced before and inside the PIN
    /// transaction to prevent card-swap signing.
    pub expected_serial: Option<ChipSerial>,
}

/// Why the document was not signed, by the device that was to sign it.
#[derive(Debug)]
pub enum DocumentSignError {
    /// The card in this computer's reader did not sign.
    Reader(ReaderSignError),
    /// The paired phone did not sign.
    Phone(PhoneSignFailure),
    /// A request carried local card binding (`reader_filter` or
    /// `expected_serial`) while targeting the paired phone.
    LocalBindingOnPhone,
}

impl fmt::Display for DocumentSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(error) => write!(f, "{error}"),
            Self::Phone(failure) => write!(f, "{failure}"),
            Self::LocalBindingOnPhone => {
                f.write_str("local reader or card serial binding cannot be used with phone signing")
            }
        }
    }
}

impl core::error::Error for DocumentSignError {}

/// The signature the apps ask for.
///
/// Timestamped by the default authority, with validation material, an
/// archive timestamp for every format (level LTA, the only level a
/// release build writes), and for a PDF the verification seal in
/// `stamp_language`. `signer_anchors` are what
/// [`crate::signer_anchors`] found on this computer; core refuses a
/// long-term request that names none.
///
/// The request carries [`SigningBuild::THIS`]: a release build refuses
/// a signature whose level cannot be reached and writes nothing; a
/// development build writes the level it reached under a
/// `-dev-<level>` name and says why in
/// [`SignReport::below_requested_level`].
#[must_use]
pub fn document_request(
    format: Format,
    reason: Option<String>,
    stamp_language: StampLanguage,
    signing_time: SigningTime,
    signer_anchors: Vec<Vec<u8>>,
    timestamp_anchors: Vec<Vec<u8>>,
) -> DocumentRequest {
    DocumentRequest {
        format,
        additional_inputs: Vec::new(),
        signing_time,
        metadata: SignatureMetadata {
            reason,
            visible_signature: (format == Format::Pades)
                .then(|| VisibleSignature::verification(stamp_language)),
            ..SignatureMetadata::default()
        },
        archive: true,
        long_term: true,
        signer_anchors,
        timestamp_anchors,
        timestamp_authorities: vec![DEFAULT_TIMESTAMP_AUTHORITY.to_owned()],
        timestamp_credentials: None,
        build: SigningBuild::THIS,
    }
}

/// The claimed signing time: `now`, to the second.
#[must_use]
pub fn signing_time_at(now: DateTime) -> SigningTime {
    SigningTime {
        year: now.year(),
        month: now.month(),
        day: now.day(),
        hour: now.hour(),
        minute: now.minutes(),
        second: now.seconds(),
    }
}

/// Sign `request` on `source`. The reader path presents `pin` to the
/// card once it is in hand and its retry counter is served; the phone
/// path takes no PIN here, the phone asks for PIN 2 on its own screen.
///
/// # Errors
/// [`DocumentSignError`] from the device that was to sign: the reader,
/// the card, the PIN, the phone, or the document's own failure.
#[expect(
    clippy::result_large_err,
    reason = "core's sign error carries its cause; a failed signing is rare and short-lived"
)]
pub fn sign(
    source: SigningSource,
    request: DocumentSignRequest,
    pin: Option<CardPin>,
) -> Result<SignReport, DocumentSignError> {
    let outcome = sign_unreported(source, request, pin, prepare_signing);
    if let Err(error) = &outcome {
        refineid_dev_errors::report!(DocumentSigning, "document not signed", error);
    }
    outcome
}

/// Sample the signing time after the timestamp wait and use that same
/// instant to select the source's trust anchors.
fn prepare_signing(source: SigningSource) -> (DateTime, crate::signer_anchors::SignerAnchors) {
    crate::http::install();
    wait_for_tsa_spacing();
    let now = refineid_doc_sign::now_date_time();
    let anchors = match source {
        SigningSource::Phone(_) => crate::signer_anchors::for_phone(now),
        SigningSource::Reader => crate::signer_anchors::for_card(now),
    };
    (now, anchors)
}

/// [`sign`], unreported.
#[expect(
    clippy::result_large_err,
    reason = "core's sign error carries its cause; a failed signing is rare and short-lived"
)]
fn sign_unreported(
    source: SigningSource,
    request: DocumentSignRequest,
    mut pin: Option<CardPin>,
    prepare: impl FnOnce(SigningSource) -> (DateTime, crate::signer_anchors::SignerAnchors),
) -> Result<SignReport, DocumentSignError> {
    // A phone cannot satisfy a local binding. Reject it before waiting
    // for the timestamp service or loading the EU Trusted Lists.
    if matches!(source, SigningSource::Phone(_))
        && (request.reader_filter.is_some() || request.expected_serial.is_some())
    {
        return Err(DocumentSignError::LocalBindingOnPhone);
    }

    let (now, anchors) = prepare(source);
    let mut all_inputs = Vec::with_capacity(1 + request.additional_inputs.len());
    let format = request.output.format();
    all_inputs.push(match request.output {
        DocumentOutput::BesideSource(_) => request.input.clone(),
        DocumentOutput::StagedPdf(folder) => folder.location(&request.input),
    });
    all_inputs.extend(request.additional_inputs.iter().cloned());
    let output = SignOutput::SignedName(PendingSignedName::new(all_inputs, format, now));
    let mut document = document_request(
        format,
        request.reason,
        request.stamp_language,
        signing_time_at(now),
        anchors.ders,
        anchors.timestamp_ders,
    );
    document.additional_inputs = request.additional_inputs;
    let outcome = match source {
        SigningSource::Phone(target) => {
            // The phone takes PIN 2 itself; a PIN typed here is dropped
            // unused and zeroized.
            drop(pin);
            drop(request.can);
            let mut outcomes = crate::phone::sign(
                target,
                vec![PhoneSignOptions {
                    input: request.input,
                    output,
                    document,
                }],
            )
            .map_err(DocumentSignError::Phone)?;
            outcomes
                .pop()
                .unwrap_or(Err(SignErrorKind::NoDocuments))
                .map_err(|kind| DocumentSignError::Phone(PhoneSignFailure { kind, cause: None }))
        }
        SigningSource::Reader => {
            struct OneShotPin(Option<CardPin>);
            impl PinSource for OneShotPin {
                fn pin(&mut self, role: PinRole) -> Result<CardPin, PinEntryError> {
                    let pin = self.0.take().ok_or(PinEntryError::Unavailable)?;
                    if pin.role() != role {
                        return Err(PinEntryError::Unavailable);
                    }
                    Ok(pin)
                }

                fn forget(&mut self) {
                    drop(self.0.take());
                }
            }
            let mut source = OneShotPin(pin.take());
            refineid_doc_sign::service::reader::sign(
                &PcscBackend,
                SignOptions {
                    input: request.input,
                    output,
                    slot: SignSlot::Qualified,
                    save_cert: None,
                    reader_filter: request.reader_filter,
                    can: request.can,
                    expected_serial: request.expected_serial,
                    document: Some(document),
                },
                &mut source,
            )
            .map_err(DocumentSignError::Reader)
        }
    };
    if outcome.is_ok() {
        record_tsa_completion();
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows language identifier of Finnish (Finland), winnt.h.
    const FINNISH_FINLAND: u16 = 0x040b;
    /// The Windows language identifier of Estonian (Estonia), winnt.h.
    const ESTONIAN_ESTONIA: u16 = 0x0425;
    /// The Windows language identifier of German (Germany), winnt.h.
    const GERMAN_GERMANY: u16 = 0x0407;
    /// An anchor the request carries unread.
    const ANCHOR: &[u8] = b"synthetic anchor";
    /// A timestamping anchor the request carries unread.
    const TSA_ANCHOR: &[u8] = b"synthetic tsa anchor";
    /// A claimed signing time.
    const SIGNING_TIME: SigningTime = SigningTime {
        year: 2026,
        month: 6,
        day: 15,
        hour: 12,
        minute: 30,
        second: 45,
    };

    #[test]
    fn the_request_is_timestamped_archived_and_sealed() {
        let pdf = document_request(
            Format::Pades,
            None,
            StampLanguage::for_windows_language(FINNISH_FINLAND),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        assert_eq!(
            pdf.timestamp_authorities,
            vec![DEFAULT_TIMESTAMP_AUTHORITY.to_owned()]
        );
        assert!(pdf.archive);
        assert!(pdf.long_term);
        assert_eq!(
            pdf.metadata.visible_signature,
            Some(VisibleSignature::verification(StampLanguage::Finnish))
        );
        assert_eq!(pdf.signing_time, SIGNING_TIME);
        assert_eq!(pdf.signer_anchors, vec![ANCHOR.to_vec()]);
        assert_eq!(pdf.timestamp_anchors, vec![TSA_ANCHOR.to_vec()]);
        let container = document_request(
            Format::AsicECades,
            Some("review".to_owned()),
            StampLanguage::for_windows_language(GERMAN_GERMANY),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        assert!(container.metadata.visible_signature.is_none());
        assert!(container.archive);
        assert!(container.long_term);
        assert_eq!(container.metadata.reason.as_deref(), Some("review"));
        let estonian_pdf = document_request(
            Format::Pades,
            None,
            StampLanguage::for_windows_language(ESTONIAN_ESTONIA),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        assert_eq!(
            estonian_pdf.metadata.visible_signature,
            Some(VisibleSignature::verification(StampLanguage::Estonian))
        );
        let xades = document_request(
            Format::AsicEXades,
            None,
            StampLanguage::for_windows_language(FINNISH_FINLAND),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        assert!(xades.archive, "ASiC-E with XAdES is archived too");
        assert!(xades.long_term);
    }

    #[test]
    fn the_request_signs_by_this_builds_rule() {
        let request = document_request(
            Format::Pades,
            None,
            StampLanguage::for_windows_language(FINNISH_FINLAND),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        #[cfg(debug_assertions)]
        assert_eq!(request.build, SigningBuild::Development);
        #[cfg(not(debug_assertions))]
        assert_eq!(request.build, SigningBuild::Release);
    }

    #[test]
    fn the_claimed_time_is_the_clock_to_the_second() {
        let now = refineid_doc_sign::now_date_time();
        let claimed = signing_time_at(now);
        assert_eq!(claimed.year, now.year());
        assert_eq!(claimed.second, now.seconds());
    }

    #[test]
    fn staging_preserves_core_name_and_only_changes_the_parent() {
        let folder = std::env::temp_dir();
        assert!(PdfStagingFolder::new(PathBuf::from(".")).is_none());
        let stage = PdfStagingFolder::new(folder.clone()).expect("temporary folder");
        let input = PathBuf::from("source/Two words.PDF");
        let now = refineid_doc_sign::now_date_time();
        let name = |input| PendingSignedName::new(vec![input], Format::Pades, now).path(None);
        let staged = name(stage.location(&input));
        assert_eq!(staged.parent(), Some(folder.as_path()));
        assert_eq!(staged.file_name(), name(input).file_name());
    }

    #[test]
    fn phone_signing_rejects_local_card_binding() {
        const SYNTHETIC_PAIR_BYTE: u8 = 0x11;
        const PAIR_ID_LEN: usize = 16;
        let pair_id =
            refineid_rapp_core::ids::PairId::from_array([SYNTHETIC_PAIR_BYTE; PAIR_ID_LEN]);
        let reader = || Some("synthetic-reader".to_owned());
        let serial = || Some(ChipSerial::new("synthetic-serial".to_owned()));
        for (reader_filter, expected_serial) in
            [(None, serial()), (reader(), None), (reader(), serial())]
        {
            let request = DocumentSignRequest {
                input: PathBuf::from("sample.pdf"),
                additional_inputs: Vec::new(),
                output: DocumentOutput::BesideSource(Format::Pades),
                reason: None,
                stamp_language: StampLanguage::for_windows_language(FINNISH_FINLAND),
                reader_filter,
                can: None,
                expected_serial,
            };
            let error = sign_unreported(
                SigningSource::Phone(crate::phone::PhoneTarget::paired(pair_id)),
                request,
                None,
                |_| panic!("a locally bound phone request reached signing setup"),
            )
            .expect_err("local binding must not fall through to phone signing");
            assert!(matches!(error, DocumentSignError::LocalBindingOnPhone));
        }
    }

    #[test]
    fn tsa_spacing_enforces_fifteen_second_interval_between_documents() {
        const PARTIAL_ELAPSED: Duration = Duration::from_secs(4);
        const REMAINING: Duration = Duration::from_secs(11);
        const FULL_ELAPSED: Duration = Duration::from_secs(15);

        let mut spacing = TsaSpacing::default();
        let t0 = Instant::now();
        assert_eq!(spacing.wait_needed(t0), Duration::ZERO);

        spacing.record_completed(t0);
        assert_eq!(spacing.wait_needed(t0), TSA_PER_DOCUMENT_SPACING);
        assert_eq!(spacing.wait_needed(t0 + PARTIAL_ELAPSED), REMAINING);
        assert_eq!(spacing.wait_needed(t0 + FULL_ELAPSED), Duration::ZERO);
    }
}
