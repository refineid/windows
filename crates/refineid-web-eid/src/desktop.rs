// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows consent and native authentication for one validated login.
#![expect(
    unsafe_code,
    reason = "per-session mutex and a modal Windows consent prompt"
)]

use crate::{browser, phone};
use refineid_agent_pipe::{
    OPERATION_LIFETIME, calling_program::InterfaceLanguage, identity::interface_language,
};
use refineid_atr::fineid::CitizenNfc;
use refineid_card_ops::document::{DocumentKind, RemoteOffer, RemoteSource};
use refineid_cms::x509::OwnedCert;
use refineid_pace::Can;
use refineid_pcsc::CardInsertion;
use refineid_rapp_core::{clock::continuous_ms, operations::CardOperation};
use refineid_web_eid::Origin;
use refineid_web_eid_host::{Failure, LoginDigest, Platform};
use refineid_windows_credential_store::{
    card_reading::{AuthenticationKey, KeyOpenError},
    card_signing::ProviderDigest,
    read_can,
};
use std::cell::OnceCell;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, NTE_USER_CANCELLED,
        SCARD_E_CANCELLED, SCARD_W_CANCELLED_BY_USER,
    },
    System::Threading::CreateMutexW,
    UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_SETFOREGROUND, MB_YESNO, MessageBoxW},
};
use windows_sys::core::w;

// The session-local mutex rejects overlapping prompts. Its existence
// confers no authority. A conflicting object can only make us decline.
struct Exclusive(HANDLE);

impl Drop for Exclusive {
    fn drop(&mut self) {
        // SAFETY: this is our unique handle, closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub struct Desktop {
    deadline: u64,
    interactive: OnceCell<Exclusive>,
    watch_pipe: Arc<AtomicBool>,
}

impl Desktop {
    pub fn new() -> Result<Self, Failure> {
        let duration = u64::try_from(OPERATION_LIFETIME.as_millis()).unwrap_or_default();
        let deadline = continuous_ms().saturating_add(duration);
        let watch_pipe = Arc::new(AtomicBool::new(false));
        let monitor = Arc::clone(&watch_pipe);
        std::thread::Builder::new()
            .spawn(move || supervise(&monitor, deadline))
            .map_err(|_| Failure::Unavailable)?;
        Ok(Self {
            deadline,
            interactive: OnceCell::new(),
            watch_pipe,
        })
    }

    fn claim(&self) -> Result<(), Failure> {
        // SAFETY: a static UTF-16 name, default ACL and no initial ownership.
        // Object lifetime serializes interactive approvals, never version probes.
        let handle = unsafe { CreateMutexW(null(), 0, w!(r"Local\RefineID.WebEid")) };
        // SAFETY: immediately follows CreateMutexW on this thread.
        let status = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(Failure::Unavailable);
        }
        let guard = Exclusive(handle);
        if status == ERROR_ALREADY_EXISTS {
            return Err(Failure::Busy);
        }
        self.interactive.set(guard).map_err(|_| Failure::Busy)
    }
}

// The absolute deadline also bounds stalled discovery and provider calls.
// End only this one-request child. Never emit a token or retry an operation.
// Do not peek while the main thread is still reading the synchronous pipe.
fn supervise(watch_pipe: &AtomicBool, deadline: u64) {
    const DISCONNECT_CHECK: Duration = Duration::from_millis(200);
    while continuous_ms() < deadline {
        if watch_pipe.load(Ordering::Relaxed) && !browser::connected() {
            break;
        }
        std::thread::sleep(DISCONNECT_CHECK);
    }
    std::process::exit(1);
}

const fn key_error(error: KeyOpenError) -> Failure {
    match error {
        KeyOpenError::Native(
            NTE_USER_CANCELLED | SCARD_W_CANCELLED_BY_USER | SCARD_E_CANCELLED,
        ) => Failure::Cancelled,
        _ => Failure::Unavailable,
    }
}

impl Platform for Desktop {
    fn active(&self) -> bool {
        // Core first calls this after accepting a complete browser frame,
        // before any potentially blocking PC/SC discovery.
        self.watch_pipe.store(true, Ordering::Relaxed);
        continuous_ms() < self.deadline && browser::connected()
    }

    fn access_number(&self, profile: CitizenNfc) -> Option<Can> {
        read_can(&profile.pcsc_atr()).ok().flatten()
    }

    fn phone(&self) -> Option<RemoteOffer> {
        phone::current()
    }

    fn consent(&self, origin: Origin<'_>) -> Result<(), Failure> {
        self.claim()?;
        let title = match interface_language() {
            InterfaceLanguage::English => "Sign in with your ID card?",
            InterfaceLanguage::Finnish => "Kirjaudutaanko henkilökortilla?",
            InterfaceLanguage::Swedish => "Logga in med id-kort?",
            InterfaceLanguage::Estonian => "Kas logida sisse ID-kaardiga?",
        };
        let question: Vec<u16> = format!("{title}\n\n{}", origin.as_str())
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: the title and complete canonical origin stay alive for
        // this synchronous modal question. No is the default.
        let choice = unsafe {
            MessageBoxW(
                null_mut(),
                question.as_ptr(),
                w!("RefineID"),
                MB_YESNO | MB_DEFBUTTON2 | MB_SETFOREGROUND,
            )
        };
        if choice == IDYES {
            Ok(())
        } else {
            Err(Failure::Cancelled)
        }
    }

    fn sign_local(
        &self,
        source: &CardInsertion,
        kind: DocumentKind,
        leaf: &OwnedCert,
        digest: LoginDigest,
        output: &mut [u8],
    ) -> Result<(), Failure> {
        if self.interactive.get().is_none() || !self.active() {
            return Err(Failure::Cancelled);
        }
        let key = match kind {
            DocumentKind::EstonianId2018 | DocumentKind::EstonianId2025 => {
                AuthenticationKey::directory(source, leaf)
            }
            DocumentKind::FinnishCitizenV31
            | DocumentKind::FinnishCitizenV40
            | DocumentKind::FinnishOrganizationV50 => AuthenticationKey::fineid(source, leaf),
            _ => return Err(Failure::Unavailable),
        }
        .map_err(key_error)?;
        if !self.active() {
            return Err(Failure::Cancelled);
        }
        let input = match &digest {
            LoginDigest::Rs256(hash) => ProviderDigest::RsaSha256(hash),
            LoginDigest::Es256(hash) => ProviderDigest::P256(hash),
            LoginDigest::Es384(hash) => ProviderDigest::P384(hash.as_bytes()),
        };
        key.sign_once(input, output).map_err(key_error)
    }

    fn sign_phone(
        &self,
        source: &RemoteSource,
        operation: CardOperation,
        output: &mut [u8],
    ) -> Result<(), Failure> {
        self.claim()?;
        // The live RAPP exchange sends its own cooperative cancellation.
        self.watch_pipe.store(false, Ordering::Relaxed);
        phone::sign(source, &operation, self.deadline, output)
    }
}
