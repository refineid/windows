// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows shares a GATT subscription across processes. The phone has
//! one channel per central. Never send another routing preamble through
//! an existing session, or let its teardown unsubscribe the next owner.
//!
//! The semaphore follows the link across threads. A foreground waiter
//! holds a second, empty kernel object, visible only until its wait ends.
//! The subscription belongs to the physical central across logon sessions.
//! A user denied access to the shared semaphore must wait instead of opening
//! an uncoordinated subscription. This is scheduling only. Neither object supplies identity or authority.

#![allow(
    unsafe_code,
    reason = "Windows named synchronization objects with owned handles"
)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

use refineid_rapp_core::engine::SESSION_RECEIVE_TICK;
use refineid_rapp_core::stream::DialCause;
use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateSemaphoreW, EVENT_MODIFY_STATE, OpenEventW, ReleaseSemaphore,
    WaitForSingleObject,
};
use windows_sys::core::{PCWSTR, w};

/// One active RAPP peripheral for this desktop. Names carry no pairing
/// material, hardware addresses or document data.
#[cfg(not(test))]
const CHANNEL: PCWSTR = w!("Global\\RefineID.RAPP.Bluetooth.Channel");
#[cfg(not(test))]
const DEMAND: PCWSTR = w!("Global\\RefineID.RAPP.Bluetooth.Waiting");

#[cfg(test)]
const CHANNEL: PCWSTR = w!("Local\\RefineID.Tests.Bluetooth.Channel");
#[cfg(test)]
const DEMAND: PCWSTR = w!("Local\\RefineID.Tests.Bluetooth.Waiting");

pub struct Channel(OwnedHandle);

fn owned(handle: HANDLE) -> Option<OwnedHandle> {
    // SAFETY: all callers pass a fresh owned kernel handle or null.
    (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
}

impl Channel {
    pub(crate) fn acquire(cause: DialCause, stopped: &dyn Fn() -> bool) -> Option<Self> {
        if stopped() {
            return None;
        }
        // SAFETY: static, terminated names, default security, no inheritance.
        let token = owned(unsafe { CreateSemaphoreW(std::ptr::null(), 1, 1, CHANNEL) })?;
        // SAFETY: the live OwnedHandle is a semaphore for this whole wait.
        let wait = |ms| unsafe { WaitForSingleObject(token.as_raw_handle(), ms) };
        match wait(0) {
            WAIT_OBJECT_0 => return Some(Self(token)),
            WAIT_TIMEOUT if cause != DialCause::Holding => {}
            _ => return None,
        }
        // An idle owner can take one receive tick to notice the request
        // and must still allow the phone its close-echo interval (§7.1).
        let deadline = Instant::now()
            + SESSION_RECEIVE_TICK
            + Duration::from_millis(refineid_rapp::QUIT_WITHDRAWAL_BOUND_MS);
        // SAFETY: the static name is terminated. No event state is used.
        let _demand = owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, DEMAND) })?;
        while !stopped() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let ms = u32::try_from(left.min(SESSION_RECEIVE_TICK).as_millis())
                .ok()?
                .max(1);
            match wait(ms) {
                WAIT_OBJECT_0 => return Some(Self(token)),
                WAIT_TIMEOUT => {}
                _ => return None,
            }
        }
        None
    }

    pub(crate) fn requested() -> bool {
        // SAFETY: the name is terminated. We only test for the object's
        // lifetime. This drops the borrowed observation handle immediately.
        owned(unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, DEMAND) }).is_some()
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        // SAFETY: constructed only after acquiring exactly one permit.
        unsafe { ReleaseSemaphore(self.0.as_raw_handle(), 1, std::ptr::null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_waiting_consumer_can_ask_for_the_link_and_cannot_take_it_until_release() {
        let acquire = |cause| Channel::acquire(cause, &|| false);
        let owner = acquire(DialCause::Holding).expect("free");
        assert!(acquire(DialCause::Holding).is_none());
        assert!(!Channel::requested());
        let (ready, waiting) = std::sync::mpsc::channel();
        let other = std::thread::spawn(move || {
            Channel::acquire(DialCause::RefreshIdentity, &|| {
                if Channel::requested() {
                    let _ = ready.send(());
                }
                false
            })
        });
        waiting.recv_timeout(SESSION_RECEIVE_TICK).expect("waiting");
        assert!(Channel::requested());
        assert!(acquire(DialCause::Holding).is_none());
        drop(owner);
        let next = other.join().expect("consumer").expect("transferred");
        assert!(!Channel::requested());
        assert!(Channel::acquire(DialCause::ConsumerRequest, &|| Channel::requested()).is_none());
        assert!(!Channel::requested());
        drop(next);
        assert!(acquire(DialCause::Holding).is_some());
    }
}
