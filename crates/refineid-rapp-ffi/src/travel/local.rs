// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local sibling of the phone image receiver. No requester, pairing or
//! network fallback. Core owns the local insertion and credential.

use std::{
    ffi::c_char,
    sync::{Arc, LazyLock},
};

use refineid_card_manager_core::travel::{ChipSerial, Failure, LocalTravel, LocalTravelCache};
use refineid_emrtd::{MrzSex, TravelDocument};
use refineid_pace::{CAN_DIGITS, Can, UnvalidatedCan};
use serde::Serialize;

use super::{Disclosure, failed, image::Raster};
use crate::{ApiFailure, copy_bytes, reply_json};

const MAX_READER_BYTES: usize = 1024;
const MAX_SERIAL_BYTES: usize = 256;

fn failure(error: Failure) -> ApiFailure {
    match error {
        Failure::Required => ApiFailure::new("travel_can_required", "Access number required."),
        Failure::Changed => ApiFailure::new("travel_changed", "Selection expired."),
        Failure::Pace => ApiFailure::new("travel_pace", "Could not open the card."),
        Failure::Access => ApiFailure::new("travel_access", "No access on this interface."),
        Failure::Read => failed(),
    }
}

unsafe fn target(reader: *const u8, size: usize, events: u32) -> Result<LocalTravel, ApiFailure> {
    // SAFETY: caller provides a readable slice for this call only.
    let bytes = unsafe { copy_bytes(reader, size, MAX_READER_BYTES, "reader") }?;
    let name = String::from_utf8(bytes).map_err(|_| failed())?;
    LocalTravel::select(name, events).map_err(failure)
}

/// # Safety
/// The caller lends a readable UTF-8 reader name for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_local_travel_current(
    reader: *const u8,
    size: usize,
    events: u32,
) -> u8 {
    u8::from(
        std::panic::catch_unwind(|| {
            // SAFETY: forwarded reader buffer contract.
            unsafe { target(reader, size, events) }.is_ok_and(|selection| selection.current())
        })
        .unwrap_or(false),
    )
}

static TRAVEL: LazyLock<LocalTravelCache> = LazyLock::new(LocalTravelCache::default);

/// End custody independently of the view lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_local_travel_clear() {
    TRAVEL.clear();
}

/// Called only while a result is retained, including with the view closed.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_local_travel_monitor() -> u8 {
    u8::from(
        std::panic::catch_unwind(|| TRAVEL.retain_current()).unwrap_or_else(|_| {
            TRAVEL.clear();
            false
        }),
    )
}

struct Reply(Arc<TravelDocument>);

impl Serialize for Reply {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mrz = self.0.mrz();
        let surname = mrz.display_surname();
        let given = mrz.display_given_names();
        let expiry = mrz
            .display_expiry_date()
            .map_err(|_| serde::ser::Error::custom("expiry"))?
            .to_string();
        Disclosure {
            document_type: Some("TD1"),
            issuing_country: mrz.display_issuing_country(),
            document_number: Some(&mrz.document_number),
            surname: Some(&surname),
            given_names: given.as_deref(),
            sex: Some(match mrz.sex {
                MrzSex::Female => "F",
                MrzSex::Male => "M",
                MrzSex::Unspecified => "X",
            }),
            nationality: mrz.display_nationality(),
            date_of_expiry: Some(&expiry),
            signature_available: Some(self.0.signature().is_some()),
        }
        .serialize(serializer)
    }
}

type Receiver = unsafe extern "C" fn(usize, u8, u32, u32, *const u8, usize) -> u8;

/// # Safety
/// The caller lends each byte slice and callback context until return.
/// Code zero asks whether the dialog is still live. P and S carry bounded
/// BGRA pixels which must be copied synchronously. No pointer may escape.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_local_travel_read(
    reader: *const u8,
    reader_size: usize,
    events: u32,
    serial: *const u8,
    serial_size: usize,
    digits: *const u8,
    size: usize,
    context: usize,
    receive: Option<Receiver>,
) -> *mut c_char {
    reply_json(|| {
        let receive = receive.filter(|_| context != 0).ok_or_else(failed)?;
        // SAFETY: the three buffers are borrowed for this call, with
        // bounds checked before copying. The validated CAN owns the secret.
        let (selection, serial, can) = unsafe {
            let selection = target(reader, reader_size, events)?;
            let serial = copy_bytes(serial, serial_size, MAX_SERIAL_BYTES, "serial")?;
            let serial = ChipSerial::new(String::from_utf8(serial).map_err(|_| failed())?);
            let can = match size {
                0 => None, // lookup only
                CAN_DIGITS if !digits.is_null() => {
                    let input = std::str::from_utf8(std::slice::from_raw_parts(digits, size))
                        .map_err(|_| failed())?;
                    Some(
                        Can::reconstruct(UnvalidatedCan::from_owned_text(input.to_owned()))
                            .map_err(|_| failed())?,
                    )
                }
                _ => return Err(failed()),
            };
            (selection, serial, can)
        };
        // SAFETY: the callback borrows only the still-live context.
        let live = || unsafe { receive(context, 0, 0, 0, std::ptr::null(), 0) != 0 };
        let document = TRAVEL
            .open(selection.clone(), serial, can, live)
            .map_err(failure)?;
        for (part, image) in [(b'P', document.portrait()), (b'S', document.signature())] {
            let Some(image) = image else { continue };
            if !live() {
                return Err(failure(Failure::Changed));
            }
            let bitmap = Raster::decode(image.as_bytes()).ok_or_else(failed)?;
            let span = bitmap.bgra();
            // SAFETY: bitmap keeps this exact initialized pixel span alive
            // until the receiver finishes copying it on this thread.
            if unsafe {
                receive(
                    context,
                    part,
                    bitmap.width(),
                    bitmap.height(),
                    span.as_ptr(),
                    span.len(),
                )
            } == 0
            {
                return Err(failed());
            }
        }
        if !live() || !selection.current() {
            return Err(failure(Failure::Changed));
        }
        Ok(Reply(document))
    })
}
