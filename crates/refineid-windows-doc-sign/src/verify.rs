// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Verifying a signed document: judge the file, ask the network about
//! revocation where the file carried no answer, and render the verdict.
//!
//! The verdict comes from `refineid_doc_sign::verification` and the
//! document's own bytes, under the anchors of the EU trusted lists
//! ([`crate::trusted_lists`]). Core may request one list refresh for a
//! missing chain before the final report receives live revocation data:
//! a signer on a verified chain the document says nothing about is
//! looked up over OCSP or CRL at `now`, through `WinHTTP`, and a
//! network that does not answer leaves the row as it was. The verdict
//! has three answers, and [`DocumentVerdict`] carries all three to the
//! screen: nothing shows valid unless core's verdict is valid. [`render`]
//! prints one record per signature for the Win32 text view. The `WinUI`
//! bridge reads the typed findings directly from [`VerifiedDocument`].

use core::fmt::{self, Display, Write as _};
use std::path::{Path, PathBuf};

use refineid_doc_sign::verification::live::live_revocation;
use refineid_doc_sign::verification::{
    DocumentFailure, DocumentFile, DocumentReport, Indeterminate, SignatureOutcome,
    SignatureReport, SignatureRow, TrustAnchors, Verdict as CoreVerdict,
};
use refineid_doc_sign::x509::DateTime;

use crate::trusted_lists::{AnchorSource, Refresh, user_anchors};

/// Why a file yielded no report.
#[derive(Debug)]
pub enum DocumentVerifyError {
    /// The file could not be read.
    Read {
        /// The file.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// The file was read and nothing in it could be judged.
    Failure {
        /// The file.
        path: PathBuf,
        /// What the verifier found instead of signatures.
        failure: DocumentFailure,
    },
}

impl Display for DocumentVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Failure { path, failure } => write!(f, "{}: {failure}", path.display()),
        }
    }
}

impl core::error::Error for DocumentVerifyError {}

/// The verdict on a whole document, as a screen shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentVerdict {
    /// Every signature is established: chain, revocation and content.
    Valid,
    /// Nothing is proven wrong, but something the verdict needs could
    /// not be established.
    Indeterminate,
    /// Something is proven wrong.
    NotValid,
}

impl DocumentVerdict {
    /// The verdict of `report`.
    #[must_use]
    pub fn of(report: &DocumentReport) -> Self {
        Self::from_core(report.verdict(), false)
    }

    /// The verdict of `document`, degrading `Valid` to `Indeterminate` when
    /// any trusted list consulted for the verification was past its
    /// `NextUpdate`.
    #[must_use]
    pub fn of_document(document: &VerifiedDocument) -> Self {
        Self::from_core(document.report.verdict(), document.lists_stale())
    }

    /// Apply the same freshness rule to a signer as to the document.
    #[must_use]
    pub fn of_signature(signature: &SignatureReport, stale: bool) -> Self {
        Self::from_core(signature.verdict(), stale)
    }

    const fn from_core(verdict: CoreVerdict, stale: bool) -> Self {
        match verdict {
            CoreVerdict::Valid if stale => Self::Indeterminate,
            CoreVerdict::Valid => Self::Valid,
            CoreVerdict::Indeterminate(_) => Self::Indeterminate,
            CoreVerdict::NotValid => Self::NotValid,
        }
    }
}

/// A judged document and where its anchors came from.
#[derive(Debug)]
pub struct VerifiedDocument {
    /// The report.
    pub report: DocumentReport,
    /// Where the trusted lists stood.
    pub lists: AnchorSource,
}

impl VerifiedDocument {
    /// Whether any trusted list consulted for this verification was past its
    /// `NextUpdate`.
    #[must_use]
    pub const fn lists_stale(&self) -> bool {
        self.report.anchors_stale() || matches!(self.lists, AnchorSource::Lists { stale: true, .. })
    }
}

/// Judge the document at `path` as of `now`, under the anchors of the
/// user's trusted lists, fetched first when they are due.
///
/// # Errors
/// [`DocumentVerifyError`] when the file cannot be read or carries
/// nothing to judge. A negative verdict is not an error.
pub fn verify_file(path: &Path, now: DateTime) -> Result<VerifiedDocument, DocumentVerifyError> {
    // Keep both passes bound to the same file, even if a download takes
    // long enough for the path to be replaced. Query live status only once.
    let file = read_document(path)?;
    let mut run = user_anchors(now, Refresh::WhenDue);
    let mut report = judge(path, &file, &run.anchors, now)?;
    if let Some(refresh) = run.refresh_for(&report) {
        run = user_anchors(now, refresh);
        report = judge(path, &file, &run.anchors, now)?;
    }
    let report = with_live_status(report, &run.anchors, now);
    Ok(VerifiedDocument {
        report,
        lists: run.source,
    })
}

/// Judge the document at `path` as of `now` under `anchors`.
///
/// Every signature is verified from the file alone, anchored on
/// `anchors`, at the earliest time a timestamp proves, else at `now`.
/// A signer on a verified chain whose revocation the file does not
/// answer is then asked about over the network; the answer is judged at
/// `now`, and no answer leaves the row unavailable.
///
/// # Errors
/// [`DocumentVerifyError`] when the file cannot be read or carries
/// nothing to judge. A negative verdict is not an error.
pub fn verify_file_under(
    path: &Path,
    anchors: &TrustAnchors,
    now: DateTime,
) -> Result<DocumentReport, DocumentVerifyError> {
    let file = read_document(path)?;
    let report = judge(path, &file, anchors, now)?;
    Ok(with_live_status(report, anchors, now))
}

fn read_document(path: &Path) -> Result<DocumentFile, DocumentVerifyError> {
    // The lock follows the handle. Core releases it after reading a PDF or CMS
    // snapshot and keeps it through the last seek for an ASiC archive.
    let file = std::fs::File::open(path)
        .and_then(|file| {
            file.try_lock_shared()?;
            Ok(file)
        })
        .map_err(|source| {
            let error = DocumentVerifyError::Read {
                path: path.to_path_buf(),
                source,
            };
            refineid_dev_errors::report!(DocumentSigning, "document not read", error);
            error
        })?;
    DocumentFile::from_file(file).map_err(|failure| rejected(path, failure))
}

fn judge(
    path: &Path,
    file: &DocumentFile,
    anchors: &TrustAnchors,
    now: DateTime,
) -> Result<DocumentReport, DocumentVerifyError> {
    refineid_doc_sign::verification::verify(file, anchors, now)
        .map_err(|failure| rejected(path, failure))
}

fn rejected(path: &Path, failure: DocumentFailure) -> DocumentVerifyError {
    let error = DocumentVerifyError::Failure {
        path: path.to_path_buf(),
        failure,
    };
    refineid_dev_errors::report!(DocumentSigning, "document not verified", error);
    error
}

fn with_live_status(
    report: DocumentReport,
    anchors: &TrustAnchors,
    now: DateTime,
) -> DocumentReport {
    crate::http::install();
    report.with_live_revocation(|signature| live_revocation(signature, anchors, now))
}

/// Between a key and its value.
const KEY_SEPARATOR: &str = ": ";
/// Between two records: one blank line.
const RECORD_SEPARATOR: &str = "\n";
/// A value the signature does not have.
const NONE: &str = "-";

/// The key of one record line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    /// The file as named.
    File,
    /// The signer label.
    Signer,
    /// The signer an `XAdES` counter-signature counter-signs.
    Countersigns,
    /// The proven time of the signature.
    Signed,
    /// The verdict.
    Verdict,
    /// One cause of a verdict other than valid.
    Reason,
    /// The trusted-list fetch time when lists are stale.
    TrustLists,
}

impl Key {
    /// The key as printed.
    const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Signer => "signer",
            Self::Countersigns => "countersigns",
            Self::Signed => "signed",
            Self::Verdict => "verdict",
            Self::Reason => "reason",
            Self::TrustLists => "trust-lists",
        }
    }
}

/// The verdict on one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Everything the verdict needs was established.
    Valid,
    /// Nothing is proven wrong, but something could not be established.
    Indeterminate,
    /// At least one check fails.
    NotValid,
    /// A verified answer says the signer is revoked.
    Revoked,
    /// The signature's profile is not implemented.
    Unsupported,
}

impl Verdict {
    /// The verdict as printed.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Indeterminate => "indeterminate",
            Self::NotValid => "not valid",
            Self::Revoked => "revoked",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One cause of a verdict other than valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// The signed content no longer matches.
    DocumentChanged,
    /// The signature does not verify.
    SignatureInvalid,
    /// The signer does not chain to a trust anchor.
    ChainUnverified,
    /// The search for the signer's chain spent its whole budget of
    /// signature verifications (`SignatureReport::chain_search_exhausted`).
    ChainSearchExhausted,
    /// No verified revocation answer speaks for the signer.
    RevocationUnknown,
    /// The signature's profile is not implemented.
    ProfileNotSupported,
    /// No trusted list was at hand, so nothing anchors a chain.
    NoTrustedLists,
    /// At least one cached trusted list was past its `NextUpdate` and could not
    /// be refreshed.
    TrustedListsStale,
}

impl Reason {
    /// The reason as printed.
    const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentChanged => "document changed",
            Self::SignatureInvalid => "signature invalid",
            Self::ChainUnverified => "certificate chain unverified",
            Self::ChainSearchExhausted => {
                "certificate chain search exhausted: too many issuers in the document"
            }
            Self::RevocationUnknown => "revocation unknown",
            Self::ProfileNotSupported => "profile not supported",
            Self::NoTrustedLists => "trusted lists not fetched: nothing can be anchored",
            Self::TrustedListsStale => "trusted lists expired: could not refresh",
        }
    }
}

/// One record: `key: value` lines, each ending in a newline.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Record(String);

impl Record {
    /// Append one `key: value` line, every control character in the
    /// value written as `\x` and two hexadecimal digits so the value
    /// stays on its line.
    fn line(&mut self, key: Key, value: impl Display) {
        self.0.push_str(key.as_str());
        self.0.push_str(KEY_SEPARATOR);
        for character in value.to_string().chars() {
            if character.is_control() {
                let _ = write!(self.0, "\\x{:02x}", u32::from(character));
            } else {
                self.0.push(character);
            }
        }
        self.0.push('\n');
    }
}

/// What one signature row comes to, ready to print.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SignatureView {
    /// The signer's name, or `-`.
    signer: String,
    /// For a counter-signature, the name of the signer it
    /// counter-signs, or `-`.
    countersigns: Option<String>,
    /// The judgement, or why there is none.
    judgement: Judgement,
    /// Value for the `trust-lists:` line when the consulted lists were stale.
    stale_trust_lists: Option<String>,
}

/// A row judged, or not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Judgement {
    /// The signature's profile is not implemented.
    Unsupported,
    /// The facts behind the verdict.
    Judged(Facts),
}

/// The facts a judged record prints.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Facts {
    /// The proven time.
    signed: Option<DateTime>,
    /// The verdict.
    verdict: Verdict,
    /// Every cause of a verdict other than valid or revoked, in check
    /// order.
    reasons: Vec<Reason>,
}

/// Every cause `signature` falls short of valid, in check order: what
/// is proven wrong, then what the verdict could not establish.
fn reasons(signature: &SignatureReport, lists: &AnchorSource, lists_stale: bool) -> Vec<Reason> {
    let mut reasons: Vec<Reason> = [
        (signature.document_intact(), Reason::DocumentChanged),
        (
            signature.cryptographic_signature_valid(),
            Reason::SignatureInvalid,
        ),
    ]
    .into_iter()
    .filter_map(|(holds, reason)| (!holds).then_some(reason))
    .collect();
    if let CoreVerdict::Indeterminate(what) = signature.verdict() {
        reasons.push(match (what, lists, lists_stale) {
            (Indeterminate::NoCertificateChain, AnchorSource::Unavailable(_), _) => {
                Reason::NoTrustedLists
            }
            (Indeterminate::NoCertificateChain, _, true) => Reason::TrustedListsStale,
            (Indeterminate::NoCertificateChain, AnchorSource::Lists { .. }, false) => {
                Reason::ChainUnverified
            }
            (Indeterminate::ChainSearchExhausted, _, _) => Reason::ChainSearchExhausted,
            (Indeterminate::RevocationUnknown, _, _) => Reason::RevocationUnknown,
        });
    } else if !signature.chain_anchored() {
        reasons.push(if signature.chain_search_exhausted() {
            Reason::ChainSearchExhausted
        } else if lists_stale {
            Reason::TrustedListsStale
        } else {
            Reason::ChainUnverified
        });
    }
    if lists_stale && !reasons.contains(&Reason::TrustedListsStale) {
        reasons.push(Reason::TrustedListsStale);
    }
    reasons
}

/// The `trust-lists:` value when any consulted list was past its `NextUpdate`.
fn stale_trust_lists_line(lists: &AnchorSource, lists_stale: bool) -> Option<String> {
    if !lists_stale {
        return None;
    }
    Some(match lists {
        AnchorSource::Lists { fetched_at, .. } => format!("{fetched_at} stale"),
        AnchorSource::Unavailable(_) => String::from("stale"),
    })
}

/// The report of `file`, one record per signature in document order,
/// records separated by a blank line, lines ending in `\n`.
#[must_use]
pub fn render(file: &str, document: &VerifiedDocument) -> String {
    let rows = document.report.rows();
    let lists_stale = document.lists_stale();
    let records: Vec<String> = rows
        .iter()
        .map(|row| view(rows, row, &document.lists, lists_stale).record(file).0)
        .collect();
    records.join(RECORD_SEPARATOR)
}

/// The view of `row`, one of `rows`, judged under anchors from `lists`.
fn view(
    rows: &[SignatureRow],
    row: &SignatureRow,
    lists: &AnchorSource,
    lists_stale: bool,
) -> SignatureView {
    let label = |entry: Option<&SignatureRow>| {
        entry
            .and_then(SignatureRow::signer)
            .and_then(|signer| signer.display_name())
            .unwrap_or(NONE)
            .to_owned()
    };
    let countersigns = row.counter_signs().map(|index| label(rows.get(index)));
    let signer = label(Some(row));
    let judgement = match row.outcome() {
        SignatureOutcome::Judged(report) => Judgement::Judged(facts(report, lists, lists_stale)),
        SignatureOutcome::Unsupported { .. } => Judgement::Unsupported,
    };
    SignatureView {
        signer,
        countersigns,
        judgement,
        stale_trust_lists: stale_trust_lists_line(lists, lists_stale),
    }
}

/// The facts of a judged signature.
fn facts(report: &SignatureReport, lists: &AnchorSource, lists_stale: bool) -> Facts {
    let verdict = verdict(report, lists_stale);
    Facts {
        signed: report.proof_of_existence(),
        verdict,
        reasons: if verdict == Verdict::Revoked {
            Vec::new()
        } else {
            reasons(report, lists, lists_stale)
        },
    }
}

/// The verdict the facts reach: core's, with a revocation named as such, and
/// `Valid` degraded to `Indeterminate` when any consulted trusted list is stale.
fn verdict(signature: &SignatureReport, lists_stale: bool) -> Verdict {
    if signature
        .revocation()
        .revoked_before(signature.proof_of_existence())
    {
        return Verdict::Revoked;
    }
    match DocumentVerdict::of_signature(signature, lists_stale) {
        DocumentVerdict::Valid => Verdict::Valid,
        DocumentVerdict::Indeterminate => Verdict::Indeterminate,
        DocumentVerdict::NotValid => Verdict::NotValid,
    }
}

impl SignatureView {
    /// The record of this signature in `file`.
    fn record(&self, file: &str) -> Record {
        let mut record = Record::default();
        record.line(Key::File, file);
        record.line(Key::Signer, &self.signer);
        if let Some(countersigned) = &self.countersigns {
            record.line(Key::Countersigns, countersigned);
        }
        let facts = match &self.judgement {
            Judgement::Unsupported => {
                record.line(Key::Signed, NONE);
                record.line(Key::Verdict, Verdict::Unsupported.as_str());
                record.line(Key::Reason, Reason::ProfileNotSupported.as_str());
                if let Some(stale) = &self.stale_trust_lists {
                    record.line(Key::TrustLists, stale);
                }
                return record;
            }
            Judgement::Judged(facts) => facts,
        };
        record.line(Key::Signed, time_or_none(facts.signed));
        record.line(Key::Verdict, facts.verdict.as_str());
        for reason in &facts.reasons {
            record.line(Key::Reason, reason.as_str());
        }
        if let Some(stale) = &self.stale_trust_lists {
            record.line(Key::TrustLists, stale);
        }
        record
    }
}

/// The time, or `-`.
fn time_or_none(time: Option<DateTime>) -> String {
    time.map_or_else(|| NONE.to_owned(), |time| time.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file as named.
    const FILE: &str = "contract.pdf";
    /// The signer label.
    const SIGNER: &str = "SURNAME GIVEN 12345678X";
    /// A name carrying a newline, a carriage return and NUL.
    const NAME_WITH_CONTROLS: &str = "SURNAME\nGIVEN\r\0";

    fn facts(verdict: Verdict, reasons: Vec<Reason>) -> Facts {
        Facts {
            signed: None,
            verdict,
            reasons,
        }
    }

    fn valid() -> Facts {
        facts(Verdict::Valid, Vec::new())
    }

    fn signed(facts: Facts) -> SignatureView {
        SignatureView {
            signer: SIGNER.to_owned(),
            countersigns: None,
            judgement: Judgement::Judged(facts),
            stale_trust_lists: None,
        }
    }

    #[test]
    fn a_valid_signature_is_one_record() {
        let text = signed(valid()).record(FILE).0;
        assert_eq!(
            text,
            format!("file: {FILE}\nsigner: {SIGNER}\nsigned: -\nverdict: valid\n")
        );
    }

    #[test]
    fn every_reason_of_a_not_valid_signature_is_a_line() {
        let text = signed(facts(
            Verdict::NotValid,
            vec![Reason::DocumentChanged, Reason::ChainUnverified],
        ))
        .record(FILE)
        .0;
        assert!(text.contains("verdict: not valid\n"));
        assert!(text.contains("reason: document changed\n"));
        assert!(text.contains("reason: certificate chain unverified\n"));
        assert!(!text.contains("reason: signature invalid\n"));
    }

    #[test]
    fn an_indeterminate_signature_never_prints_valid_and_says_why() {
        for (reason, line) in [
            (
                Reason::ChainUnverified,
                "reason: certificate chain unverified\n",
            ),
            (
                Reason::ChainSearchExhausted,
                "reason: certificate chain search exhausted: too many issuers in the document\n",
            ),
            (Reason::RevocationUnknown, "reason: revocation unknown\n"),
            (
                Reason::NoTrustedLists,
                "reason: trusted lists not fetched: nothing can be anchored\n",
            ),
            (
                Reason::TrustedListsStale,
                "reason: trusted lists expired: could not refresh\n",
            ),
        ] {
            let text = signed(facts(Verdict::Indeterminate, vec![reason]))
                .record(FILE)
                .0;
            assert!(text.contains("verdict: indeterminate\n"));
            assert!(!text.contains("verdict: valid"));
            assert!(text.contains(line));
        }
    }

    #[test]
    fn a_revoked_signature_names_no_other_cause() {
        let text = signed(facts(Verdict::Revoked, Vec::new())).record(FILE).0;
        assert!(text.ends_with("verdict: revoked\n"));
    }

    #[test]
    fn an_unsupported_signature_names_its_reason() {
        let view = SignatureView {
            signer: SIGNER.to_owned(),
            countersigns: None,
            judgement: Judgement::Unsupported,
            stale_trust_lists: None,
        };
        let text = view.record(FILE).0;
        assert!(text.contains("signed: -\nverdict: unsupported\nreason: profile not supported\n"));
    }

    #[test]
    fn a_counter_signature_names_the_signer_it_countersigns() {
        let view = SignatureView {
            signer: "Second Signer".to_owned(),
            countersigns: Some(SIGNER.to_owned()),
            judgement: Judgement::Judged(valid()),
            stale_trust_lists: None,
        };
        let text = view.record(FILE).0;
        assert!(text.contains(&format!("signer: Second Signer\ncountersigns: {SIGNER}\n")));
    }

    #[test]
    fn control_characters_stay_on_their_line() {
        const ESCAPED_SIGNER_LINE: &str = "signer: SURNAME\\x0aGIVEN\\x0d\\x00\n";
        let view = SignatureView {
            signer: NAME_WITH_CONTROLS.to_owned(),
            countersigns: None,
            judgement: Judgement::Judged(valid()),
            stale_trust_lists: None,
        };
        let text = view.record(FILE).0;
        assert!(text.contains(ESCAPED_SIGNER_LINE));
        assert_eq!(
            text.lines().count(),
            signed(valid()).record(FILE).0.lines().count()
        );
    }

    #[test]
    fn stale_trusted_lists_print_fetch_time_and_reason() {
        let fetched_at = DateTime::from_unix_duration(core::time::Duration::ZERO).expect("epoch");
        let source = AnchorSource::Lists {
            fetched_at,
            stale: true,
        };
        let line = stale_trust_lists_line(&source, true);
        assert_eq!(line.as_deref(), Some("1970-01-01T00:00:00Z stale"));
        let view = SignatureView {
            signer: SIGNER.to_owned(),
            countersigns: None,
            judgement: Judgement::Judged(facts(
                Verdict::Indeterminate,
                vec![Reason::TrustedListsStale],
            )),
            stale_trust_lists: line,
        };
        let text = view.record(FILE).0;
        assert!(text.contains("verdict: indeterminate\n"));
        assert!(!text.contains("verdict: valid"));
        assert!(text.contains("reason: trusted lists expired: could not refresh\n"));
        assert!(text.contains("trust-lists: 1970-01-01T00:00:00Z stale\n"));
    }

    #[test]
    fn a_file_that_is_no_document_is_a_failure() {
        let dir =
            std::env::temp_dir().join(format!("refineid-windows-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("{error}"));
        let file = dir.join("notes.txt");
        std::fs::write(&file, b"synthetic notes").unwrap_or_else(|error| panic!("{error}"));
        let outcome = verify_file_under(
            &file,
            &TrustAnchors::default(),
            refineid_doc_sign::now_date_time(),
        );
        let _removed = std::fs::remove_dir_all(&dir);
        assert!(matches!(
            outcome,
            Err(DocumentVerifyError::Failure {
                failure: DocumentFailure::NotASignedDocument,
                ..
            })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn archive_handle_blocks_writes_and_survives_path_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        use refineid_doc_sign::verification::{Unreadable, asic::AsicReadError};
        use std::{fs, io::Write as _};

        let directory = std::env::temp_dir().join(format!("refineid-open-{}", std::process::id()));
        fs::create_dir(&directory)?;
        let path = directory.join("input.asice");
        let moved = directory.join("original.asice");
        let archive = refineid_doc_sign::asic::xades_container(&[], b"").ok_or("test archive")?;
        fs::File::create_new(&path)?.write_all(&archive)?;
        let document = read_document(&path)?;
        let mut writer = fs::File::options().write(true).open(&path)?;
        assert!(writer.write_all(b"changed").is_err());
        fs::rename(&path, &moved)?;
        fs::File::create_new(&path)?.write_all(b"replacement")?;
        let result = judge(
            &path,
            &document,
            &TrustAnchors::default(),
            refineid_doc_sign::now_date_time(),
        );
        drop(document);
        writer.write_all(b"released")?;
        drop(writer);
        fs::remove_file(moved)?;
        fs::remove_file(path)?;
        fs::remove_dir(directory)?;
        assert!(matches!(
            result,
            Err(DocumentVerifyError::Failure {
                failure: DocumentFailure::Unreadable(Unreadable::Container(
                    AsicReadError::NoDataObjects
                )),
                ..
            })
        ));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn pdf_snapshot_does_not_keep_an_editor_locked() -> Result<(), Box<dyn std::error::Error>> {
        use std::{fs, io::Write as _};
        let path =
            std::env::temp_dir().join(format!("refineid-snapshot-{}.pdf", std::process::id()));
        let mut editor = fs::File::create_new(&path)?;
        editor.write_all(b"%PDF-1.7")?;
        let document = read_document(&path)?;
        editor.write_all(b"another revision")?;
        drop(editor);
        fs::remove_file(path)?;
        drop(document);
        Ok(())
    }

    #[test]
    fn a_missing_file_is_a_read_error() {
        let missing = std::env::temp_dir().join("refineid-windows-verify-missing.pdf");
        assert!(matches!(
            verify_file_under(
                &missing,
                &TrustAnchors::default(),
                refineid_doc_sign::now_date_time()
            ),
            Err(DocumentVerifyError::Read { .. })
        ));
    }
}
