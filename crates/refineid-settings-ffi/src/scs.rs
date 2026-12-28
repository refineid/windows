// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synchronous SCS boundary. The host owns TLS, lifetime and consent.
//! Core owns HTTP framing, transactions, signed messages and verification.

use std::{ffi::CString, panic::catch_unwind, time::SystemTime};

use refineid_auth::{UnvalidatedSecret, credentials::PIN_MAX_LENGTH};
use refineid_card_manager_core::scs::{LocalService, PinFailure, ReaderGeneration};
use refineid_scs::{SignOperation, SignPurpose, SignRequest, http, localhost, values};
use zeroize::Zeroizing;

type Output = extern "C" fn(*const u8, usize);
type Reply = extern "C" fn(*const u8, usize, Feedback, u8);

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Feedback {
    None,
    Invalid,
    Wrong,
    Blocked,
    Protected,
    Unavailable,
}
type Active = extern "C" fn() -> i32;
type Prompt = extern "C" fn(*const Consent, *mut u8, usize) -> usize;
const HEADER_END: &[u8] = b"\r\n\r\n";

/// Borrowed only for the synchronous consent callback.
#[repr(C)]
pub struct Consent {
    origin: *const core::ffi::c_char,
    slot: u8,
    operation: Operation,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Operation {
    Handshake,
    Authenticate,
    Sign,
    Cms,
}

#[repr(i32)]
#[derive(Clone, Copy)]
pub enum Status {
    Invalid = -1,
    Incomplete = 0,
    Complete = 1,
}

fn emit(output: Output, bytes: &[u8]) {
    output(bytes.as_ptr(), bytes.len());
}

/// The loopback port specified by Core.
#[unsafe(no_mangle)]
pub const extern "C" fn refineid_scs_port() -> u16 {
    values::PORT
}

/// Create one transaction manager per listener, returning null on failure.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_scs_open() -> *mut LocalService {
    catch_unwind(|| Box::into_raw(Box::<LocalService>::default())).unwrap_or_default()
}

/// # Safety
/// Pass the live handle returned by `refineid_scs_open` once, after all calls have returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_scs_close(manager: *mut LocalService) {
    if !manager.is_null() {
        // SAFETY: the managed SafeHandle releases its sole ownership after all dispatch calls.
        drop(unsafe { Box::from_raw(manager) });
    }
}

/// Issue certificates around a Windows-held P-256 key. Only the public key crosses the ABI.
///
/// # Safety
/// The SPKI must remain readable for `len` bytes. Callbacks must copy their borrowed slices
/// before returning and never unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_scs_issue(
    spki: *const u8,
    len: u16,
    leaf: Option<Output>,
    root: Option<Output>,
) -> i32 {
    let (Some(leaf), Some(root)) = (leaf, root) else {
        return 0;
    };
    if spki.is_null() {
        return 0;
    }
    let issued = catch_unwind(|| {
        // SAFETY: the host pins the SPKI for the duration of this call.
        let key = unsafe { std::slice::from_raw_parts(spki, usize::from(len)) };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?;
        let chain = localhost::issue_chain(key, i64::try_from(now.as_secs()).ok()?).ok()?;
        emit(leaf, &chain.leaf().to_der());
        emit(root, &chain.root().to_der());
        Some(())
    });
    i32::from(matches!(issued, Ok(Some(()))))
}

fn consent(request: &SignRequest<'_>, prompt: Prompt) -> Option<UnvalidatedSecret> {
    let origin = CString::new(request.origin()?).ok()?;
    let info = Consent {
        origin: origin.as_ptr(),
        slot: match request.purpose() {
            SignPurpose::Authentication => super::PIN1_SLOT,
            SignPurpose::Qualified => super::PIN2_SLOT,
        },
        operation: match request.operation() {
            SignOperation::BeginHandshake => Operation::Handshake,
            SignOperation::AuthenticationChallenge => Operation::Authenticate,
            SignOperation::Document => Operation::Sign,
            SignOperation::CmsPades => Operation::Cms,
        },
    };
    let mut buffer = Zeroizing::new([0_u8; PIN_MAX_LENGTH]);
    let length = prompt(&raw const info, buffer.as_mut_ptr(), buffer.len());
    let input = buffer.get(..length)?;
    (!input.is_empty()).then(|| UnvalidatedSecret::from_owned_bytes(input.to_owned()))
}

fn process(
    manager: &LocalService,
    generation: ReaderGeneration,
    bytes: &[u8],
    prompt: Prompt,
    active: Active,
    output: Reply,
) -> Status {
    // The final TLS read can contain both the end of the header and body bytes.
    // Enforce the head limit even when the separator arrived in that read.
    if bytes.len() > values::HTTP_HEAD_MAXIMUM_LENGTH
        && !bytes
            .windows(HEADER_END.len())
            .take(values::HTTP_HEAD_MAXIMUM_LENGTH + 1)
            .any(|window| window == HEADER_END)
    {
        return Status::Invalid;
    }
    let exchange = match http::assemble(bytes) {
        http::Assembly::NeedMoreData => return Status::Incomplete,
        http::Assembly::Invalid => return Status::Invalid,
        http::Assembly::Complete(exchange) => exchange,
    };
    if exchange.request.host.is_none() || active() == 0 {
        return Status::Invalid;
    }
    let (response, failure) = manager.dispatch(
        &exchange,
        generation,
        |request: &SignRequest<'_>| consent(request, prompt),
        || active() != 0,
    );
    let (notice, remaining) = match failure {
        None => (Feedback::None, 0),
        Some(PinFailure::Invalid) => (Feedback::Invalid, 0),
        Some(PinFailure::Wrong(n)) => (Feedback::Wrong, n.get()),
        Some(PinFailure::Blocked) => (Feedback::Blocked, 0),
        Some(PinFailure::Protected(n)) => (Feedback::Protected, n.get()),
        Some(PinFailure::Unavailable) => (Feedback::Unavailable, 0),
    };
    if active() == 0 {
        // Keep local feedback for an already spent try. Do not publish a reply.
        if failure.is_some() {
            output(core::ptr::null(), 0, notice, remaining);
        }
        return Status::Invalid;
    }
    output(response.as_ptr(), response.len(), notice, remaining);
    Status::Complete
}

/// # Safety
/// Keep the manager alive, `input` readable for `length` bytes and callbacks valid
/// until return. No callback may unwind or retain pointers. The consent callback
/// can write only within the given capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_scs_dispatch(
    manager: *const LocalService,
    generation: u64,
    input: *const u8,
    length: usize,
    prompt: Option<Prompt>,
    active: Option<Active>,
    output: Option<Reply>,
) -> Status {
    let (Some(prompt), Some(active), Some(output)) = (prompt, active, output) else {
        return Status::Invalid;
    };
    if manager.is_null()
        || input.is_null()
        || length
            > values::HTTP_HEAD_MAXIMUM_LENGTH + HEADER_END.len() + values::HTTP_BODY_MAXIMUM_LENGTH
    {
        return Status::Invalid;
    }
    catch_unwind(|| {
        // SAFETY: SafeHandle keeps the manager alive, and the host pins the input
        // for the whole call. Neither borrowed pointer nor callback escapes.
        let manager = unsafe { &*manager };
        let bytes = unsafe { std::slice::from_raw_parts(input, length) };
        process(
            manager,
            ReaderGeneration::observed(generation),
            bytes,
            prompt,
            active,
            output,
        )
    })
    .unwrap_or(Status::Invalid)
}

#[cfg(test)]
mod tests {
    use super::{Consent, LocalService, Status, process};
    use std::sync::atomic::{AtomicBool, Ordering};

    static CALLED: AtomicBool = AtomicBool::new(false);

    extern "C" fn deny(_: *const Consent, _: *mut u8, _: usize) -> usize {
        CALLED.store(true, Ordering::Relaxed);
        0
    }

    extern "C" fn record(_: *const u8, _: usize, _: super::Feedback, _: u8) {
        CALLED.store(true, Ordering::Relaxed);
    }

    extern "C" fn running() -> i32 {
        1
    }

    extern "C" fn stopped() -> i32 {
        0
    }

    #[test]
    fn incomplete_invalid_or_stopped_exchanges_never_prompt_or_respond() {
        let manager = LocalService::default();
        let receive = |request: &[u8], active: super::Active| {
            process(
                &manager,
                super::ReaderGeneration::observed(0),
                request,
                deny,
                active,
                record,
            )
        };
        assert!(matches!(
            receive(b"GET /version HTTP/1.1\r\nHost: local", running),
            Status::Incomplete
        ));
        for request in [
            b"GET /version HTTP/1.1\r\n\r\n".as_slice(),
            b"GET /version HTTP/1.1\r\nHost: example.test\r\n\r\n",
        ] {
            assert!(matches!(receive(request, running), Status::Invalid));
        }
        let mut oversized = b"GET /version HTTP/1.1\r\nHost: localhost\r\nX-Test: ".to_vec();
        oversized.resize(super::values::HTTP_HEAD_MAXIMUM_LENGTH + 1, b'a');
        oversized.extend_from_slice(super::HEADER_END);
        assert!(matches!(receive(&oversized, running), Status::Invalid));
        assert!(matches!(
            receive(b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n", stopped),
            Status::Invalid
        ));
        assert!(!CALLED.load(Ordering::Relaxed));
    }
}
