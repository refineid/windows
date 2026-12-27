// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Development-only insertion timing. ETW supplies timestamps and process
//! identity. The event ID is the entire schema. Never accept event data.

/// Milestones shared by the watcher and the card module. Keep IDs stable.
#[derive(Clone, Copy, Debug)]
#[repr(u16)]
pub enum Stage {
    /// Watcher pass begins.
    Scan = 1,
    /// Reader inventory starts.
    Inventory = 2,
    /// Core begins reading the local authentication document.
    Readiness = 3,
    /// Core admits this insertion for authentication.
    Ready = 4,
    /// Silent recovery opens the reader's authentication key.
    Provider = 5,
    /// Historical event for the former two-key lookup.
    Pair = 6,
    /// Historical event for the former container fallback.
    Fallback = 7,
    /// Personal store enumeration starts.
    PersonalRead = 8,
    /// Inventory judgment returns.
    Judged = 9,
    /// Registry issuer discovery starts.
    Discovery = 10,
    /// Core returned its publication registry.
    Discovered = 11,
    /// An eligible insertion lacks its authentication link.
    Recovery = 12,
    /// Windows accepted a new authentication context.
    AuthAdded = 13,
    /// Historical event for signing repair.
    SigningAdded = 14,
    /// Intermediate store reconciliation starts.
    Issuers = 15,
    /// Intermediate store reconciliation succeeded.
    Published = 16,
    /// Watcher enters PC/SC notification wait.
    Waiting = 17,
    /// PC/SC notification wait returns.
    Wake = 18,
    /// Card module acquisition starts.
    Acquire = 19,
    /// Acquisition requests the card transaction.
    Transaction = 20,
    /// The primary authentication file read starts.
    Primary = 21,
    /// Card model construction starts.
    Model = 22,
    /// The initial card model and virtual container cache are loaded.
    Acquired = 23,
    /// Container freshness verification starts.
    Refresh = 24,
    /// Windows requested container information.
    Container = 25,
    /// Windows requested a virtual card file.
    ReadFile = 26,
    /// A matching issuer path is available in memory.
    Quick = 27,
    /// Fresh authentication and key association were confirmed.
    Confirmed = 28,
    /// Publication needs a later pass.
    Deferred = 29,
    /// The public transaction is available to Core.
    Channel = 30,
    /// A replay-safe public read enters the transport.
    Exchange = 31,
    /// The public read returned to Core.
    Response = 32,
    /// Core finished processing the authentication observation.
    ReadDone = 33,
    /// The named reader opened successfully.
    Connected = 34,
    /// Windows reported a reset during the document session.
    Reset = 35,
    /// The public read session did not complete.
    SessionError = 36,
    /// The reader-scoped provider returned a store.
    Listening = 37,
    /// The provider confirmed the active container.
    Signalled = 38,
    /// No observer was available to the provider.
    NoListener = 39,
    /// Physical qualified certificate read starts.
    QualifiedRead = 40,
    /// The qualified certificate and algorithm were decoded.
    QualifiedReady = 41,
    /// The listener exhausted the wait without a complete message.
    ArrivalTimeout = 42,
    /// The kernel client identity or insertion binding did not match.
    ArrivalRejected = 43,
    /// A current reader inventory check completed after notification.
    InventoryChecked = 44,
    /// The qualified leaf was already observed on this insertion.
    QualifiedReused = 45,
    /// The reader inventory changed or could not be established.
    InsertionChanged = 46,
}

/// A timing failure must never affect a card operation.
#[cfg(not(all(windows, debug_assertions, not(test))))]
#[inline]
pub const fn mark(_stage: Stage) {}

/// Emit a payload-free timing marker in a diagnostic build.
#[cfg(all(windows, debug_assertions, not(test)))]
pub fn mark(stage: Stage) {
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EVENT_DESCRIPTOR, EventRegister, EventUnregister, EventWrite, TRACE_LEVEL_INFORMATION,
    };
    use windows_sys::core::GUID;
    static PROVIDER: GUID = GUID::from_u128(0x7325_7fc0_7c6d_48ef_b203_cda8_df50_6467);
    let mut handle = 0;
    let descriptor = EVENT_DESCRIPTOR {
        Id: stage as u16,
        Level: u8::try_from(TRACE_LEVEL_INFORMATION).unwrap_or_default(),
        ..Default::default()
    };
    // SAFETY: the provider and descriptor live through their calls. No
    // callbacks or event payload. Unregister before a host can unload us.
    unsafe {
        if EventRegister(
            &raw const PROVIDER,
            None,
            core::ptr::null(),
            &raw mut handle,
        ) == 0
        {
            EventWrite(handle, &raw const descriptor, 0, core::ptr::null());
            EventUnregister(handle);
        }
    }
}
