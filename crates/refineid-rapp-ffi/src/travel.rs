// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One foreground request on the scanner that the window actually observed.
//! The existing watch owns the encrypted session. No redial or identity grace
//! can resume a scan. Only the synchronous caller receives the answer.

mod image;
mod local;

use std::ffi::c_char;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use refineid_rapp::{CertificateFingerprint, TravelDocument, TravelProgress, TravelRequest};
use refineid_rapp_ble::phone::PhoneLink;
use refineid_rapp_core::engine::{Observation, OperationOutcome, SelectionEvent, Session};
use refineid_rapp_core::message::{ProgressEvent, ResultError};
use refineid_rapp_core::operations::{CardOperation, CardOperationResult};
use serde::{Serialize, Serializer};

use super::{
    ApiFailure, OPERATION_EXPIRY_MS, PhoneRequester, check_session, registry_entry_apply,
    reply_json, watching,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Details,
    Portrait,
    Signature,
}

impl Part {
    const fn parse(value: u8) -> Option<Self> {
        match value {
            b'D' => Some(Self::Details),
            b'P' => Some(Self::Portrait),
            b'S' => Some(Self::Signature),
            _ => None,
        }
    }

    fn request(self, holder: Option<CertificateFingerprint>) -> Option<TravelRequest> {
        use TravelRequest as Field;
        // A later tap must identify the same travel document. Do not fetch
        // either image with the initial read, or request the other image.
        const DOCUMENT: u16 =
            Field::DOCUMENT_TYPE | Field::ISSUING_COUNTRY | Field::DOCUMENT_NUMBER;
        let fields = match self {
            // RAPP includes signature availability only with DETAILS. Keep the
            // birth date and personal number out of the WinUI projection.
            Self::Details => Field::DETAILS,
            Self::Portrait => DOCUMENT | Field::PORTRAIT,
            Self::Signature => DOCUMENT | Field::SIGNATURE,
        };
        TravelRequest::reconstruct(fields, holder).ok()
    }
}

type Answer = Result<TravelDocument, ApiFailure>;

struct Job {
    selection: Observation,
    request: TravelRequest,
    result: Sender<Answer>,
}

enum Transfer {
    Idle,
    Queued(Job),
    Reading(Option<TravelProgress>),
    // The session worker may now drain status changes. The UI worker
    // still owns this operation through decoding and synchronous delivery.
    Delivering,
    Cancelled,
}

pub struct Scanner {
    ticket: u64,
    selection: Observation,
    holder: Option<CertificateFingerprint>,
    transfer: Transfer,
}

#[derive(Serialize)]
pub struct ScannerDto {
    ticket: u64,
    progress: Option<u8>,
}

const WHOLE: u64 = 100;

fn percent(progress: TravelProgress) -> u8 {
    // Core enforces 0 <= accepted <= total <= 16 MiB and a nonzero total.
    u8::try_from(progress.accepted() * WHOLE / progress.total()).unwrap_or_default()
}

impl Scanner {
    pub fn observe(
        slot: &mut Option<Self>,
        current: Option<Observation>,
        holder: Option<CertificateFingerprint>,
    ) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        if slot
            .as_ref()
            .is_some_and(|s| Some(s.selection) == current && s.holder == holder)
        {
            return;
        }
        *slot = current.map(|selection| Self {
            ticket: NEXT.fetch_add(1, Ordering::Relaxed),
            selection,
            holder,
            transfer: Transfer::Idle,
        });
    }

    pub fn snapshot(&self) -> Option<ScannerDto> {
        let progress = match &self.transfer {
            Transfer::Reading(progress) => progress.map(percent),
            Transfer::Cancelled => return None,
            Transfer::Idle | Transfer::Queued(_) | Transfer::Delivering => None,
        };
        Some(ScannerDto {
            ticket: self.ticket,
            progress,
        })
    }

    fn take(&mut self) -> Option<Job> {
        if matches!(self.transfer, Transfer::Queued(_))
            && let Transfer::Queued(job) =
                std::mem::replace(&mut self.transfer, Transfer::Reading(None))
        {
            return Some(job);
        }
        None
    }
}

fn selected<T>(handle: u64, ticket: u64, f: impl FnOnce(&mut Scanner) -> T) -> Option<T> {
    registry_entry_apply(handle, |shared| {
        let scanner = shared.scanner.as_mut()?;
        (!shared.end_requested
            && scanner.ticket == ticket
            && !matches!(scanner.transfer, Transfer::Cancelled))
        .then(|| f(scanner))
    })
    .flatten()
}

pub fn cancelled(handle: u64) -> bool {
    registry_entry_apply(handle, |shared| {
        shared
            .scanner
            .as_ref()
            .is_some_and(|s| matches!(s.transfer, Transfer::Cancelled))
    })
    .unwrap_or(true)
}

fn unavailable() -> ApiFailure {
    ApiFailure::new("scanner_unavailable", "No current scanner.")
}

fn failed() -> ApiFailure {
    ApiFailure::new("travel_failed", "The travel document could not be read.")
}

/// Run on the session owner, without holding the registry or display locks.
pub fn serve(
    handle: u64,
    requester: &mut PhoneRequester,
    session: &mut Session<PhoneLink>,
) -> bool {
    let Some((ticket, job)) = registry_entry_apply(handle, |shared| {
        let scanner = shared.scanner.as_mut()?;
        Some((scanner.ticket, scanner.take()?))
    })
    .flatten() else {
        return false;
    };
    if check_session(requester, session).is_err() || !watching(handle) {
        return true;
    }
    let outcome = requester.execute_selected(
        session,
        job.selection,
        &CardOperation::ReadTravelDocument(job.request),
        OPERATION_EXPIRY_MS,
        &mut |event| match event {
            SelectionEvent::Withdrawn => {
                // Invalidate the UI ticket before waiting for the rejection.
                // This is a peer withdrawal, not user cancellation.
                registry_entry_apply(handle, |shared| shared.scanner = None);
            }
            SelectionEvent::Progress(ProgressEvent::TravelRead(progress)) => {
                selected(handle, ticket, |scanner| {
                    if let Transfer::Reading(latest) = &mut scanner.transfer {
                        *latest = Some(progress);
                    }
                });
            }
            SelectionEvent::Progress(_) => {}
        },
    );
    if check_session(requester, session).is_err()
        || session.scanner(job.request.fingerprint()) != Some(job.selection)
        || !watching(handle)
    {
        return true;
    }
    let answer = match outcome {
        Ok(OperationOutcome::Completed(CardOperationResult::TravelDocument(document))) => {
            Ok(document)
        }
        Ok(
            OperationOutcome::Rejected(ResultError::UserCancelled) | OperationOutcome::Cancelled(_),
        ) => Err(ApiFailure::new("cancelled", "Cancelled.")),
        _ => Err(failed()),
    };
    selected(handle, ticket, |scanner| {
        scanner.transfer = Transfer::Delivering;
        let _ = job.result.send(answer);
    });
    true
}

fn request(handle: u64, ticket: u64, part: Part) -> Result<Receiver<Answer>, ApiFailure> {
    let (result, answer) = channel();
    selected(handle, ticket, |scanner| {
        if !matches!(scanner.transfer, Transfer::Idle) {
            return Err(unavailable());
        }
        scanner.transfer = Transfer::Queued(Job {
            selection: scanner.selection,
            request: part.request(scanner.holder).ok_or_else(failed)?,
            result,
        });
        Ok(answer)
    })
    .ok_or_else(unavailable)?
}

#[unsafe(no_mangle)]
pub extern "C" fn refineid_rapp_cancel_travel(handle: u64, ticket: u64) {
    // The session owner observes this cancellation on its next receive.
    selected(handle, ticket, |scanner| {
        scanner.transfer = Transfer::Cancelled;
    });
}

// No media or native buffers in JSON. Borrow text from Core's validated,
// zeroizing result only for serialization, then drop the entire disclosure.
struct Reply(TravelDocument);

#[derive(Serialize)]
struct Disclosure<'a> {
    document_type: Option<&'a str>,
    issuing_country: Option<&'a str>,
    document_number: Option<&'a str>,
    surname: Option<&'a str>,
    given_names: Option<&'a str>,
    sex: Option<&'a str>,
    nationality: Option<&'a str>,
    date_of_expiry: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_available: Option<bool>,
}

impl Serialize for Reply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Disclosure::from(self.0.fields()).serialize(serializer)
    }
}

impl<'a> From<&'a refineid_rapp::RappTravelDocument> for Disclosure<'a> {
    fn from(fields: &'a refineid_rapp::RappTravelDocument) -> Self {
        Disclosure {
            document_type: fields.document_type.as_deref(),
            issuing_country: fields.issuing_country.as_deref(),
            document_number: fields.document_number.as_deref(),
            surname: fields.surname.as_deref(),
            given_names: fields.given_names.as_deref(),
            sex: fields.sex.as_deref(),
            nationality: fields.nationality.as_deref(),
            date_of_expiry: fields.date_of_expiry.as_deref(),
            signature_available: fields.signature_available,
        }
    }
}

/// # Safety
/// The caller owns context and its pixel receiver for the duration of this
/// call. It must synchronously copy the given BGRA span and never retain its
/// address. The callback runs on the calling thread, never the session thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_rapp_read_travel(
    handle: u64,
    ticket: u64,
    command: u8,
    context: usize,
    receive: Option<unsafe extern "C" fn(usize, u32, u32, *const u8, usize) -> u8>,
) -> *mut c_char {
    let mut started = false;
    let response = reply_json(|| {
        let receive = receive.filter(|_| context != 0).ok_or_else(failed)?;
        let part = Part::parse(command).ok_or_else(failed)?;
        let answer = request(handle, ticket, part)?;
        started = true;
        let document = answer
            .recv_timeout(Duration::from_millis(OPERATION_EXPIRY_MS))
            .unwrap_or_else(|_| {
                refineid_rapp_cancel_travel(handle, ticket);
                Err(unavailable())
            })?;
        let fields = document.fields();
        let pixels = match part {
            Part::Details => None,
            Part::Portrait => Some(
                image::Raster::decode(fields.portrait.as_deref().ok_or_else(failed)?)
                    .ok_or_else(failed)?,
            ),
            // No signature is itself a disclosure about one document.
            // Still return its key for comparison with the selected document.
            Part::Signature => fields
                .signature
                .as_deref()
                .map(|encoded| image::Raster::decode(encoded).ok_or_else(failed))
                .transpose()?,
        };
        if !watching(handle) || selected(handle, ticket, |_| ()).is_none() {
            return Err(unavailable());
        }
        if let Some(bitmap) = pixels {
            let bytes = bitmap.bgra();
            // SAFETY: bitmap owns exactly this initialized pixel span for
            // the entire callback. Caller guarantees the receiver contract.
            if unsafe {
                receive(
                    context,
                    bitmap.width(),
                    bitmap.height(),
                    bytes.as_ptr(),
                    bytes.len(),
                )
            } == 0
            {
                return Err(failed());
            }
        }
        Ok(Reply(document))
    });
    // The callback may cancel reentrantly and the watcher may have received
    // a new status while decoding. Commit only the still-current delivery.
    if !started
        || (watching(handle)
            && selected(handle, ticket, |scanner| {
                if !matches!(scanner.transfer, Transfer::Delivering) {
                    return false;
                }
                scanner.transfer = Transfer::Idle;
                true
            }) == Some(true))
    {
        return response;
    }
    // SAFETY: this invocation of reply_json created the response. It has
    // not escaped to the caller, so wipe it instead of returning it.
    unsafe { super::refineid_rapp_string_free(response) };
    reply_json::<(), _>(|| Err(unavailable()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn winui_omits_personal_identifiers_and_keeps_signature_availability() {
        for available in [false, true] {
            let fields = refineid_rapp::RappTravelDocument {
                date_of_birth: Some("2000-02-29".into()),
                personal_number: Some("SAMPLE".into()),
                signature_available: Some(available),
                ..Default::default()
            };
            let json = serde_json::to_value(Disclosure::from(&fields)).expect("projection");
            assert!(json.get("date_of_birth").is_none());
            assert!(json.get("personal_number").is_none());
            assert_eq!(json["signature_available"], available);
        }
    }

    #[test]
    fn each_tap_requests_only_its_fields_and_the_shared_document_key() {
        let details = Part::Details.request(None).expect("details");
        let portrait = Part::Portrait.request(None).expect("portrait");
        let signature = Part::Signature.request(None).expect("signature");
        let key = TravelRequest::DOCUMENT_TYPE
            | TravelRequest::ISSUING_COUNTRY
            | TravelRequest::DOCUMENT_NUMBER;
        assert_eq!(portrait.fields() ^ TravelRequest::PORTRAIT, key);
        assert_eq!(signature.fields() ^ TravelRequest::SIGNATURE, key);
        assert_eq!(
            details.fields() | portrait.fields() | signature.fields(),
            TravelRequest::ALL
        );
        assert_eq!(
            details.fields() & (TravelRequest::PORTRAIT | TravelRequest::SIGNATURE),
            0
        );
        assert_eq!(details.fields(), TravelRequest::DETAILS);
        assert!(details.fingerprint().is_none());
        let fingerprint = CertificateFingerprint::of_certificate(b"holder");
        assert_eq!(
            Part::Details
                .request(Some(fingerprint))
                .expect("bound")
                .fingerprint(),
            Some(fingerprint)
        );
        assert!(Part::parse(b'?').is_none());
    }

    #[test]
    fn chip_progress_is_rounded_down_until_the_last_byte() {
        for total in 1..=WHOLE + 1 {
            for accepted in 0..=total {
                let progress = TravelProgress::reconstruct(accepted, total).expect("counts");
                let displayed = u64::from(percent(progress));
                assert!(displayed * total <= WHOLE * accepted);
                assert!(WHOLE * accepted < (displayed + 1) * total);
                assert_eq!(displayed == WHOLE, accepted == total);
            }
        }
    }
}
