// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

//! The presentation of the FINEID cards' CA certificates (Windows STPA
//! W-R-26): after every pass of the card watch, the user's CA store holds
//! the issuing CA of each card in a reader, and in a development build a
//! DVV test card's root, and none of a card that left
//! (`refineid-windows-credential-store` `card_cas`).

use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::UnvalidatedCertificate;
use refineid_pkcs15::fs::{CertSlot, Pkcs15Ops as _};
use refineid_windows_credential_store::card_cas::{CardCas, present_card_cas};
use refineid_windows_credential_store::card_certificates::ReadersReading;
use refineid_windows_credential_store::card_reading::served_by_card_module;

/// Reads the root and issuing CA of each FINEID card (as identified by
/// Windows' card database for its answer to reset) in `readers`, without a
/// credential, and presents what each card offers.
///
/// Cards not registered to `refineid_minidriver.dll` are never opened or
/// sent `SELECT`. When `readers` is `None` (a transient PC/SC error), the
/// store is left untouched until the next pass.
pub fn present(readers: Option<&ReadersReading>) {
    let Some(readers) = readers else {
        return;
    };
    let backend = PcscBackend;
    let mut present = Vec::new();
    for reader in readers.readers() {
        let Some(atr) = reader.card.as_ref() else {
            continue;
        };
        if served_by_card_module(atr) != Some(true) {
            continue;
        }
        let reader_id = ReaderId::new(reader.name.as_str().to_owned());
        let Ok(mut card) = backend.open_session(&reader_id, ReaderAccessCap::Read) else {
            continue;
        };
        if card.select_pkcs15_application().is_err() {
            continue;
        }
        let Ok(root) = card.read_certificate(CertSlot::RootCa) else {
            continue;
        };
        let issuing = card.read_certificate(CertSlot::IssuingCaEcc).ok();
        present.extend(CardCas::from_card(
            root.as_bytes(),
            issuing.as_ref().map(UnvalidatedCertificate::as_bytes),
        ));
    }
    if let Err(error) = present_card_cas(&present) {
        refineid_dev_errors::report!(Agent, "card CAs not presented", error);
    }
}
