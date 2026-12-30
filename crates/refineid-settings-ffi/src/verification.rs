// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A read-only projection of Core evidence. No DER, paths, network errors or
//! formatted diagnostics cross into the user interface. The Win32 text
//! renderer and this bridge both use the same freshness-aware verdict.

use refineid_doc_sign::NameExt;
use refineid_doc_sign::verification::asic::AsicReadError;
use refineid_doc_sign::verification::{
    DocumentFailure, Revision, Revocation, SignatureLevel, SignatureOutcome, SignatureReport,
    SignatureRow, TimestampReport, Unreadable,
};
use refineid_doc_sign::x509::DateTime;
use refineid_windows_doc_sign::trusted_lists::AnchorSource;
use refineid_windows_doc_sign::verify::{DocumentVerdict, DocumentVerifyError, VerifiedDocument};
use serde::{Serialize, Serializer};

/// One file can be unreadable without discarding the rest of the batch.
#[derive(Serialize)]
#[serde(tag = "kind")]
enum FileReport {
    Verified {
        #[serde(with = "Verdict")]
        verdict: DocumentVerdict,
        lists: Lists,
        signatures: Vec<Signature>,
        document_timestamps: Vec<Stamp>,
    },
    Unreadable,
    Unsigned,
    Unsupported,
    TooLarge,
    ReadFailed,
}

#[derive(Serialize)]
#[serde(remote = "DocumentVerdict")]
enum Verdict {
    Valid,
    Indeterminate,
    NotValid,
}

#[derive(Serialize)]
#[serde(tag = "kind")]
enum Lists {
    Current { fetched: Instant },
    Stale { fetched: Instant },
    Unavailable,
}

/// Project verification outcomes without exposing the private wire types.
pub fn project(result: Result<&VerifiedDocument, &DocumentVerifyError>) -> impl Serialize + use<> {
    match result {
        Ok(document) => FileReport::of(document),
        Err(DocumentVerifyError::Read { .. }) => FileReport::ReadFailed,
        Err(DocumentVerifyError::Failure { failure, .. }) => match failure {
            DocumentFailure::Unreadable(
                Unreadable::Source | Unreadable::Container(AsicReadError::Read),
            ) => FileReport::ReadFailed,
            DocumentFailure::Unreadable(_) => FileReport::Unreadable,
            DocumentFailure::TooLarge(_) => FileReport::TooLarge,
            DocumentFailure::NoSignatures => FileReport::Unsigned,
            DocumentFailure::UnsupportedProfile(_) | DocumentFailure::NotASignedDocument => {
                FileReport::Unsupported
            }
        },
    }
}

impl FileReport {
    fn of(document: &VerifiedDocument) -> Self {
        let stale = document.lists_stale();
        let lists = match document.lists {
            AnchorSource::Lists { fetched_at, .. } if stale => Lists::Stale {
                fetched: Instant(fetched_at),
            },
            AnchorSource::Lists { fetched_at, .. } => Lists::Current {
                fetched: Instant(fetched_at),
            },
            AnchorSource::Unavailable(_) => Lists::Unavailable,
        };
        let rows = document.report.rows();
        Self::Verified {
            verdict: DocumentVerdict::of_document(document),
            lists,
            signatures: rows
                .iter()
                .map(|row| Signature::of(row, rows, stale))
                .collect(),
            document_timestamps: document
                .report
                .document_timestamps()
                .iter()
                .map(|report| Stamp::from(report.timestamp()))
                .collect(),
        }
    }
}

/// Dates stay typed until serialization to the UTC wire representation.
struct Instant(DateTime);

impl Serialize for Instant {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "time")]
enum Stamp {
    Anchored(Instant),
    Claimed(Instant),
    Invalid,
    Unsupported,
}

impl From<&TimestampReport> for Stamp {
    fn from(report: &TimestampReport) -> Self {
        match report {
            TimestampReport::Anchored { time, .. } => Self::Anchored(Instant(*time)),
            TimestampReport::Claimed { time, .. } => Self::Claimed(Instant(*time)),
            TimestampReport::Invalid { .. } => Self::Invalid,
            TimestampReport::Unsupported { .. } => Self::Unsupported,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "at")]
enum Status {
    Good(Instant),
    Revoked(Instant),
    RevokedAfterProof(Instant),
    Unavailable,
}

impl Status {
    fn of(report: &SignatureReport) -> Self {
        match report.revocation() {
            Revocation::Good { at } => Self::Good(Instant(at)),
            Revocation::Revoked { at, .. }
                if report
                    .revocation()
                    .revoked_before(report.proof_of_existence()) =>
            {
                Self::Revoked(Instant(at))
            }
            Revocation::Revoked { at, .. } => Self::RevokedAfterProof(Instant(at)),
            Revocation::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Serialize)]
enum Chain {
    Anchored,
    SearchExhausted,
    Unverified,
}

#[derive(Serialize)]
enum Content {
    Intact,
    Changed,
    LaterChange,
}

#[derive(Serialize)]
struct Signature {
    signer: Option<String>,
    countersigns: Option<CounterTarget>,
    assessment: Assessment,
}

#[derive(Serialize)]
struct CounterTarget {
    index: usize,
    signer: Option<String>,
}

fn name(row: &SignatureRow) -> Option<String> {
    row.signer()
        .and_then(refineid_doc_sign::verification::SignerIdentity::display_name)
        .map(str::to_owned)
}

impl Signature {
    fn of(row: &SignatureRow, rows: &[SignatureRow], stale: bool) -> Self {
        Self {
            signer: name(row),
            countersigns: row.counter_signs().map(|index| CounterTarget {
                index,
                signer: rows.get(index).and_then(name),
            }),
            assessment: match row.outcome() {
                SignatureOutcome::Unsupported { .. } => Assessment::Unsupported,
                SignatureOutcome::Judged(report) => Assessment::Judged(Findings::of(report, stale)),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind")]
enum Assessment {
    Unsupported,
    Judged(Findings),
}

/// Only a verified archive can carry a renewal instant.
#[derive(Serialize)]
#[serde(tag = "kind", content = "until")]
enum Preservation {
    Unverified,
    Basic,
    Timestamped,
    LongTerm,
    RenewBefore(Instant),
    RenewalDue(Instant),
}

impl From<SignatureLevel> for Preservation {
    fn from(level: SignatureLevel) -> Self {
        match level {
            SignatureLevel::Unverified => Self::Unverified,
            SignatureLevel::Basic => Self::Basic,
            SignatureLevel::Timestamped => Self::Timestamped,
            SignatureLevel::LongTerm => Self::LongTerm,
            SignatureLevel::Archival(window) if window.expired() => {
                Self::RenewalDue(Instant(window.until()))
            }
            SignatureLevel::Archival(window) => Self::RenewBefore(Instant(window.until())),
        }
    }
}

#[derive(Serialize)]
struct Findings {
    preservation: Preservation,
    #[serde(with = "Verdict")]
    verdict: DocumentVerdict,
    issuer: Option<String>,
    content: Content,
    signature_valid: bool,
    chain: Chain,
    revocation: Status,
    proven: Option<Instant>,
    timestamps: Box<[Stamp]>,
    archives: Box<[Stamp]>,
    validated_at: Instant,
}

impl Findings {
    fn of(report: &SignatureReport, stale: bool) -> Self {
        let issuer = report.signer_certificate().view().issuer;
        Self {
            preservation: report.level().into(),
            verdict: DocumentVerdict::of_signature(report, stale),
            issuer: issuer
                .common_name()
                .map(|name| name.as_str().to_owned())
                .or_else(|| issuer.rfc4514())
                .filter(|name| !name.is_empty()),
            content: match report.revision() {
                Revision::ChangedAfterSigning(_) => Content::LaterChange,
                _ if report.document_intact() => Content::Intact,
                _ => Content::Changed,
            },
            signature_valid: report.cryptographic_signature_valid(),
            chain: if report.chain_anchored() {
                Chain::Anchored
            } else if report.chain_search_exhausted() {
                Chain::SearchExhausted
            } else {
                Chain::Unverified
            },
            revocation: Status::of(report),
            proven: report.proof_of_existence().map(Instant),
            timestamps: report.timestamps().iter().map(Stamp::from).collect(),
            archives: report
                .archive_timestamps()
                .iter()
                .map(|archive| Stamp::from(archive.timestamp()))
                .collect(),
            validated_at: Instant(report.validation_time()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use refineid_doc_sign::verification::TrustAnchors;
    use refineid_windows_doc_sign::verify::verify_file_under;

    use super::*;

    #[test]
    fn signed_and_modified_pdfs_preserve_independent_checks()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../doc/verification");
        let now = refineid_doc_sign::now_date_time();
        for (file, verdict, content, level) in [
            ("RefineID-original.pdf", "Indeterminate", "Intact", "Basic"),
            ("RefineID-modified.pdf", "NotValid", "Changed", "Unverified"),
        ] {
            let report = verify_file_under(&directory.join(file), &TrustAnchors::default(), now)?;
            let document = VerifiedDocument {
                report,
                lists: AnchorSource::Lists {
                    fetched_at: now,
                    stale: false,
                },
            };
            let json = serde_json::to_value(project(Ok(&document)))?;
            assert_eq!(json["kind"], "Verified");
            assert_eq!(json["verdict"], verdict);
            assert_eq!(json["lists"]["kind"], "Current");
            assert!(json.get("report").is_none());
            let Some([row]) = json["signatures"].as_array().map(Vec::as_slice) else {
                return Err("expected one signature".into());
            };
            let facts = &row["assessment"];
            assert_eq!(facts["kind"], "Judged");
            assert_eq!(facts["content"], content);
            assert_eq!(facts["preservation"]["kind"], level);
            assert!(facts["preservation"].get("until").is_none());
            assert_eq!(facts["signature_valid"], true);
            assert_eq!(facts["issuer"], "RefineID sample signer");
            assert_eq!(facts["chain"], "Unverified");
            assert_eq!(facts["revocation"]["kind"], "Unavailable");
            assert_eq!(facts["verdict"], verdict);
            assert!(facts["proven"].is_null());
            assert!(facts.get("claimed").is_none());
            assert!(row["countersigns"].is_null());
            let stale = VerifiedDocument {
                lists: AnchorSource::Lists {
                    fetched_at: now,
                    stale: true,
                },
                ..document
            };
            let json = serde_json::to_value(project(Ok(&stale)))?;
            assert_eq!(json["lists"]["kind"], "Stale");
            assert_eq!(json["verdict"], verdict);
        }
        Ok(())
    }

    #[test]
    fn file_errors_are_not_verdicts_or_paths() -> Result<(), serde_json::Error> {
        let unreadable = DocumentFailure::Unreadable;
        for (failure, kind) in [
            (DocumentFailure::NoSignatures, "Unsigned"),
            (unreadable(Unreadable::Source), "ReadFailed"),
            (
                unreadable(Unreadable::Container(AsicReadError::Read)),
                "ReadFailed",
            ),
            (
                unreadable(Unreadable::Container(AsicReadError::NoDataObjects)),
                "Unreadable",
            ),
        ] {
            let error = DocumentVerifyError::Failure {
                path: "example.asice".into(),
                failure,
            };
            assert_eq!(
                serde_json::to_value(project(Err(&error)))?,
                serde_json::json!({"kind":kind})
            );
        }
        Ok(())
    }
}
