// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A one-shot local notification for a newly inserted card.
//!
//! The pipe name identifies a reader event, never a document. Only the
//! installed agent can receive a binding to the provider's live card.

use crate::card_certificates::CardId;
use refineid_dev_errors::insertion::{Stage, mark};
use refineid_digest::{SHA256_LEN, Sha256};
use std::fmt::Write as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GENERIC_WRITE, GetLastError,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_INBOUND, ReadFile,
    SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

const ARRIVAL_LIMIT: Duration = Duration::from_secs(1);
const CHECK_INTERVAL: Duration = Duration::from_millis(10);
const BINDING_SIZE: u32 = 32;
const _: () = assert!(BINDING_SIZE as usize == SHA256_LEN);

struct Arrival {
    service: u32,
    endpoint: Sha256,
}

impl Arrival {
    fn new(reader: &str, generation: u32, service: u32) -> Option<Self> {
        let generation = core::num::NonZeroU16::new(u16::try_from(generation).ok()?)?;
        if reader.is_empty() || service == 0 {
            return None;
        }
        let key = format!("RefineID arrival v1/{service}/{generation}/{reader}");
        Some(Self {
            service,
            endpoint: Sha256::of(key.as_bytes()),
        })
    }

    fn name(&self) -> Vec<u16> {
        let mut label = String::from(r"\\.\pipe\RefineID.Ready.2.");
        for byte in self.endpoint.as_bytes() {
            let _written = write!(&mut label, "{byte:02x}");
        }
        label.encode_utf16().chain([0]).collect()
    }

    fn binding(&self, card: CardId) -> Sha256 {
        let mut input = [0; SHA256_LEN + crate::card_certificates::CARD_ID_BYTES];
        input[..SHA256_LEN].copy_from_slice(self.endpoint.as_bytes());
        input[SHA256_LEN..].copy_from_slice(card.as_bytes());
        Sha256::of(&input)
    }
}

/// One local open and a fixed-size public digest. Anonymous SQOS prevents
/// impersonation. No retry or read from the agent inside the provider.
pub fn signal(reader: &str, generation: u32, card: CardId, installed: impl FnOnce(u32) -> bool) {
    // SAFETY: no preconditions.
    let Some(arrival) = Arrival::new(reader, generation, unsafe { GetCurrentProcessId() }) else {
        return;
    };
    let name = arrival.name();
    // SAFETY: local, terminated pipe name. Never inherit a handle or wait
    // for a busy pipe. Both handles are owned until their last use.
    let pipe = unsafe {
        let raw = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            core::ptr::null_mut(),
        );
        if raw == INVALID_HANDLE_VALUE {
            mark(Stage::NoListener);
            return;
        }
        OwnedHandle::from_raw_handle(raw)
    };
    let mut pid = 0;
    // SAFETY: synchronous pipe handle and writable process ID.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0
        || !installed(pid)
    {
        mark(Stage::Deferred);
        return;
    }
    let binding = arrival.binding(card);
    let mut written = 0;
    // SAFETY: the installed listener reserves space for this one digest.
    // The digest lives until the synchronous write completes.
    if unsafe {
        WriteFile(
            pipe.as_raw_handle(),
            binding.as_bytes().as_ptr(),
            BINDING_SIZE,
            &raw mut written,
            core::ptr::null_mut(),
        )
    } != 0
        && written == BINDING_SIZE
    {
        mark(Stage::Signalled);
    }
}

/// Only a complete message from the propagation service can confirm a card.
enum Receipt {
    Pending,
    Rejected,
    Matched,
}

fn receive(pipe: &OwnedHandle, arrival: &Arrival, card: CardId) -> Receipt {
    let mut client = 0;
    let mut bytes = [0; SHA256_LEN];
    let mut read = 0;
    // SAFETY: one synchronous nonblocking server. Check the kernel-reported
    // PID even if the client already closed. Never accept a partial digest.
    unsafe {
        if ConnectNamedPipe(pipe.as_raw_handle(), core::ptr::null_mut()) != 0 {
            return Receipt::Pending;
        }
        match GetLastError() {
            ERROR_PIPE_LISTENING => return Receipt::Pending,
            ERROR_PIPE_CONNECTED | ERROR_NO_DATA => {}
            _ => return Receipt::Rejected,
        }
        if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut client) == 0
            || client != arrival.service
        {
            return Receipt::Rejected;
        }
        if ReadFile(
            pipe.as_raw_handle(),
            bytes.as_mut_ptr(),
            BINDING_SIZE,
            &raw mut read,
            core::ptr::null_mut(),
        ) == 0
        {
            return if GetLastError() == ERROR_NO_DATA {
                Receipt::Pending
            } else {
                Receipt::Rejected
            };
        }
    }
    if read == BINDING_SIZE && Sha256::from_bytes(bytes) == arrival.binding(card) {
        Receipt::Matched
    } else {
        Receipt::Rejected
    }
}

/// One kernel pipe for one reader generation. Polling it must never
/// contend for the smart-card service that is producing the message.
pub(crate) struct Listener {
    pipe: OwnedHandle,
    arrival: Arrival,
}

impl Listener {
    pub(crate) fn open(reader: &str, generation: u32, pid: u32) -> Option<Self> {
        let arrival = Arrival::new(reader, generation, pid)?;
        let name = arrival.name();
        // SAFETY: terminated name, first and only server instance, no inheritance
        // or remote clients. No credentials, commands or variable-length messages.
        let pipe = unsafe {
            let raw = CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                BINDING_SIZE,
                0,
                core::ptr::null(),
            );
            if raw == INVALID_HANDLE_VALUE {
                return None;
            }
            OwnedHandle::from_raw_handle(raw)
        };
        mark(Stage::Listening);
        Some(Self { pipe, arrival })
    }

    /// Only a timely message can start confirmation. No reader inventory
    /// runs between polls. Publication still needs live evidence.
    pub(crate) fn wait(self, card: CardId) -> bool {
        let start = Instant::now();
        poll(
            || receive(&self.pipe, &self.arrival, card),
            || start.elapsed(),
        )
    }
}

fn poll(mut receive: impl FnMut() -> Receipt, elapsed: impl Fn() -> Duration) -> bool {
    loop {
        match receive() {
            Receipt::Matched => {
                if elapsed() < ARRIVAL_LIMIT {
                    return true;
                }
                mark(Stage::ArrivalTimeout);
                return false;
            }
            Receipt::Rejected => {
                mark(Stage::ArrivalRejected);
                return false;
            }
            Receipt::Pending => {}
        }
        let remaining = ARRIVAL_LIMIT.saturating_sub(elapsed());
        if remaining.is_zero() {
            mark(Stage::ArrivalTimeout);
            return false;
        }
        std::thread::sleep(CHECK_INTERVAL.min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card_certificates::CARD_ID_BYTES;
    const CARD: CardId = CardId::from_bytes([1; CARD_ID_BYTES]);
    const OTHER: CardId = CardId::from_bytes([0; CARD_ID_BYTES]);
    const FIRST: u32 = 1;
    const NEXT: u32 = 2;
    #[test]
    fn only_a_current_reader_card_and_service_share_a_binding() {
        let pid = std::process::id();
        let wanted = Arrival::new("contact", FIRST, pid).expect("fixture");
        for other in [
            Arrival::new("contact", NEXT, pid),
            Arrival::new("other", FIRST, pid),
            Arrival::new("contact", FIRST, pid.wrapping_add(1)),
        ] {
            let other = other.expect("fixture");
            assert_ne!(wanted.name(), other.name());
            assert_ne!(wanted.binding(CARD), other.binding(CARD));
        }
        assert_ne!(wanted.binding(CARD), wanted.binding(OTHER));
        assert!(Arrival::new("contact", 0, pid).is_none());
        assert!(Arrival::new("contact", u32::MAX, pid).is_none());
        assert!(Arrival::new("contact", FIRST, 0).is_none());
    }
    #[test]
    fn only_the_matching_local_client_can_confirm() {
        let pid = std::process::id();
        for card in [CARD, OTHER] {
            let listener = Listener::open("local test", FIRST, pid).expect("listener");
            signal("local test", FIRST, card, |peer| peer == pid);
            assert_eq!(listener.wait(CARD), card == CARD);
        }
    }

    #[test]
    fn only_a_timely_matching_notification_can_begin_confirmation() {
        assert!(poll(|| Receipt::Matched, || Duration::ZERO));
        assert!(!poll(|| Receipt::Matched, || ARRIVAL_LIMIT));
        assert!(!poll(|| Receipt::Pending, || ARRIVAL_LIMIT));
        assert!(!poll(|| Receipt::Rejected, || Duration::ZERO));
    }
}
