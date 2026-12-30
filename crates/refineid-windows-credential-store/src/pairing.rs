// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Durable pairing storage, protected to the Windows user by DPAPI.
//!
//! RAPP requires the pair keys to live in device-only, non-migrating secret
//! storage (RAPP v26.12.29 section 4.3 item 4). The whole pairing set is
//! serialized by [`refineid_rapp_core::persistence`], protected with
//! `CryptProtectData` to the current user under a purpose entropy, and
//! written as one file in the user's local application data, through a
//! temporary file of its own and a rename, so an insert, update, or removal
//! replaces the set at once. Only this Windows user, on this computer, can
//! unprotect it. The set is one file rather than a Credential Manager
//! credential, which holds at most `CRED_MAX_CREDENTIAL_BLOB_SIZE` (2560)
//! bytes.
//!
//! DPAPI separates Windows users and does not separate people who share one
//! Windows user, so the set holds no certificate of a holder: the card's
//! authentication certificate is read from the phone at every session and
//! kept in the memory of the process that holds it. A record the phone
//! revoked keeps the phone's name for
//! [`REVOCATION_NOTICE_DAYS`](refineid_rapp_core::store::REVOCATION_NOTICE_DAYS).
//! Every load and every change judges the set by the store's clock, and
//! writes what is left when the judgement changed it. A reader beside the
//! owner does this too, since it may be the only program running; a write
//! it cannot make is tried again by the next one.
//!
//! One stamp of the set's file (its length and times, which every write's
//! rename changes) decides what a look at the store costs. Housekeeping,
//! what lies beside the set, is done when the file differs from the one
//! this process last kept house at: at its first load, after every change,
//! and once after another process changed the set, never at every load or
//! [`ProtectedPairingStore::follow`] of an unchanged set, since a process
//! loads the store for each operation. It removes unprotected copies,
//! obsolete files and sightings that no longer bound an offer. The agent
//! alone reconciles browser certificates. Opening a pairing for a key
//! operation must never change another process's Windows key link.
//!
//! The keys stay in `Zeroizing` buffers, are wiped from every intermediate
//! buffer, and are never logged. The store deletes, unread, every
//! unprotected copy of the set it finds: plaintext files in the user's and
//! the machine's application data, and the generic credential.
//!
//! [`ProtectedPairingStore`] keeps the decoded records in memory so it can
//! satisfy the borrowing [`PairingStore`] contract, and writes the set through
//! on every change, after re-reading it: a change is never written over a set
//! that could not be read.
//!
//! Cleanup holds the update lock from read through deletion or rewrite.
//! While a writer is active, readers can still use a current snapshot
//! without changing the pairing set or its sightings.
//!
//! Beside the set, in a directory of plain files, one per pairing, the
//! store keeps the last card a session heard present (RAPP v26.12.29
//! section 8.4): a pair identifier, the fingerprint of a public certificate
//! and a time, nothing secret. Every requester process of this user offers
//! the phone's identity by it, and a session refreshes it every few
//! seconds, so it is not written through the protected set. Each pairing's
//! file is replaced whole, so no write reads another's or touches it. A
//! fingerprint still says which card was here, so a sighting is kept only
//! while its pairing serves and it bounds an offer: no longer than the grace
//! of section 8.4 item 3, or until the next `RefineID` process of this user
//! runs when that is later.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use refineid_rapp_core::ids::PairId;
use refineid_rapp_core::persistence::{
    PairingCodecError, PairingSet, decode_pairing_records, encode_pairing_records,
};
use refineid_rapp_core::presence::{CardSighting, decode_sighting, encode_sighting};
use refineid_rapp_core::store::{
    PairingRecord, PairingState, PairingStore, StoreError, drop_outlived_revocations,
    revoke_pairing,
};
use zeroize::Zeroizing;

use crate::CredentialStoreError;

/// The wall clock the store judges its bounds by: milliseconds since the
/// Unix epoch.
type Clock = fn() -> u64;

/// A pairing store protected to the Windows user by DPAPI.
///
/// The decoded records are held in memory and mirrored to one protected
/// file. Construct it with [`ProtectedPairingStore::load`], which reads and
/// decodes whatever is already stored for this Windows user.
#[derive(Debug)]
pub struct ProtectedPairingStore {
    records: Vec<PairingRecord>,
    sightings: Vec<(PairId, CardSighting)>,
    directory: PathBuf,
    clock: Clock,
    /// Whether a pairing stored by an earlier build was removed and no
    /// pairing has been stored since.
    earlier_pairing_removed: bool,
    /// The protected set's file as it was just before this value last read
    /// it for [`Self::follow`], or `None` while that is not known.
    followed: Option<SetStamp>,
    confirming: Option<Confirmation>,
}

/// What the protected set's file looked like at one look: its length and
/// its modification and creation times, `None` for no file. A write
/// replaces the file through a rename, which changes them.
type SetStamp = Option<(
    u64,
    Option<std::time::SystemTime>,
    Option<std::time::SystemTime>,
)>;

impl ProtectedPairingStore {
    /// Loads this user's stored pairing set, or an empty store when none
    /// exists yet, after deleting every unprotected copy of a set.
    ///
    /// A record whose writer exited before the peer confirmed storage is
    /// removed with its keys on the next load (RAPP §4.3 item 4). A live
    /// confirmation is left in place but cannot serve a session.
    /// A record the codec refuses is left out, and the set is
    /// written back without it. A set this build cannot decode, and that no
    /// later build wrote, is deleted with its card sightings. Either way the
    /// user is told to pair again ([`Self::earlier_pairing_removed`]).
    /// Drop expired revocation notices, obsolete files and stale sightings.
    ///
    /// # Errors
    ///
    /// Fails when an unprotected copy in this user's profile cannot be
    /// deleted, the protected set cannot be read or unprotected, the stored
    /// set is of a later build's format or cannot be deleted, or this build
    /// is not running on Windows.
    pub fn load() -> Result<Self, CredentialStoreError> {
        Self::load_with(
            profile_directory()?,
            refineid_rapp_core::clock::unix_time_ms,
        )
    }

    /// Loads the pairing set kept in `directory`, judged by `clock`.
    fn load_with(directory: PathBuf, clock: Clock) -> Result<Self, CredentialStoreError> {
        let housekeeping = housekeeping_due(&directory, set_stamp(&directory));
        if housekeeping {
            remove_unprotected_copies(&directory)?;
            remove_earlier_build_files(&directory);
        }
        let read = || -> Result<_, CredentialStoreError> {
            let followed = set_stamp(&directory);
            let set = read_pairing_set(&directory)?.map_or_else(
                || Ok(PairingSet::default()),
                |blob| decode_pairing_records(&blob),
            );
            Ok((followed, set))
        };
        let mut lock = try_lock(&directory, PAIRING_SET_LOCK_FILE).ok().flatten();
        let (mut followed, mut decoded) = read()?;
        // Never retire a set based on an unlocked read. A writer may have
        // replaced it, even with a file of the same size and timestamp.
        if lock.is_none() && !decoded.as_ref().is_ok_and(|set| set.refused == 0) {
            lock = Some(lock_set(&directory).map_err(|error| CredentialStoreError::file(&error))?);
            (followed, decoded) = read()?;
        }
        let mut set_removed = false;
        let set = match decoded {
            Ok(set) => set,
            Err(PairingCodecError::UnsupportedVersion) => {
                return Err(CredentialStoreError::InvalidStoredPairing);
            }
            Err(error) => {
                delete_pairing_set_in(&directory)?;
                refineid_dev_errors::report!(Rapp, "stored pairing set removed", error);
                leave_earlier_pairing_notice(&directory);
                set_removed = true;
                PairingSet::default()
            }
        };
        let sightings = read_sightings(&directory);
        let earlier_pairing_removed = directory.join(EARLIER_PAIRING_NOTICE).exists();
        let mut store = Self {
            records: set.records,
            sightings,
            directory,
            clock,
            earlier_pairing_removed,
            followed: Some(if set_removed { None } else { followed }),
            confirming: None,
        };
        let bounded = drop_outlived_revocations(&mut store.records, clock());
        let pending = store
            .records
            .iter()
            .any(|entry| entry.state() == PairingState::Unconfirmed);
        let mut rewritten = false;
        if lock.is_some() && (pending || set.refused > 0 || bounded) {
            let before = store.records.len();
            if pending && let Ok(Some(_idle)) = confirmation_lock(&store.directory) {
                store
                    .records
                    .retain(|entry| entry.state() != PairingState::Unconfirmed);
            }
            rewritten = store.records.len() != before || set.refused > 0;
            if rewritten {
                store.persist()?;
                if set.refused > 0 {
                    leave_earlier_pairing_notice(&store.directory);
                    store.earlier_pairing_removed = true;
                }
            } else if bounded {
                store.persist_bound();
            }
        }
        if lock.is_some() && (housekeeping || rewritten || bounded || set_removed) {
            store.prune_sightings_and_writes();
        } else {
            store.hold_bounding_sightings();
        }
        Ok(store)
    }

    /// Whether a pairing an earlier build stored, in a format this build
    /// does not read, was removed and no pairing has been stored since: the
    /// user is told to pair again.
    #[must_use]
    pub const fn earlier_pairing_removed(&self) -> bool {
        self.earlier_pairing_removed
    }

    /// The number of stored pairings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the store holds no pairings.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The most recently stored usable pairing, if any: one that serves
    /// (neither revoked nor awaiting the peer's storage confirmation).
    ///
    /// A caller that reconnects to a stored pairing needs its `pair_id` and
    /// keys without having kept them from the pairing ceremony.
    #[must_use]
    pub fn usable_pairing(&self) -> Option<&PairingRecord> {
        self.records.iter().rfind(|record| record.serves())
    }

    /// All stored pairing records.
    #[must_use]
    pub fn records(&self) -> &[PairingRecord] {
        &self.records
    }

    /// Records that the phone revoked `pair_id` with its `pairing_revoked`
    /// close (RAPP v26.12.29 section 4.6 item 4): the keys are destroyed and
    /// the record stays so the user is told.
    ///
    /// # Errors
    ///
    /// Fails when no such pairing is stored, the stored set cannot be read,
    /// or the set cannot be written.
    pub fn revoke_by_peer(&mut self, pair_id: PairId) -> Result<(), StoreError> {
        revoke_pairing(self, pair_id, true, (self.clock)())
    }

    /// Replaces the records held here with the stored set as it is now, so
    /// a change applies to what is stored and not to the copy this value was
    /// loaded with: another store instance, in this process or another, may
    /// have forgotten or revoked a pairing or deleted the set in the
    /// meantime. A set that is gone leaves the records empty.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] when the set cannot be read; the records
    /// held here stay as they were, and a change written over a set that
    /// could not be read would lose it.
    pub fn refresh(&mut self) -> Result<(), StoreError> {
        if self.reread()? {
            if let Ok(_lock) = lock_set(&self.directory)
                && self.reread()?
            {
                self.persist_bound();
            }
            self.prune_sightings_and_writes();
        }
        Ok(())
    }

    /// Cheap session-loop check. Changes include forgetting or replacing
    /// a pairing in another process. This does not read or decrypt the set.
    #[must_use]
    pub fn pairing_changed(&self) -> bool {
        self.followed != Some(set_stamp(&self.directory))
    }

    /// Brings the card sightings and records held here up to what is
    /// stored, at the cost of reading the sightings and the set file's
    /// metadata while the set is unchanged: the protected set is read and
    /// unprotected again only when its file changed since this value last
    /// read it, as [`Self::refresh`] does. A reader that asks at every call
    /// of a host, as the PKCS#11 module does, stays cheap.
    ///
    /// # Errors
    ///
    /// As [`Self::refresh`].
    pub fn follow(&mut self) -> Result<(), StoreError> {
        let stamp = set_stamp(&self.directory);
        if self.followed == Some(stamp) {
            self.sightings = read_sightings(&self.directory);
            self.hold_bounding_sightings();
            return Ok(());
        }
        let housekeeping = housekeeping_due(&self.directory, stamp);
        let bounded = self.reread()?;
        if bounded
            && let Ok(_lock) = lock_set(&self.directory)
            && self.reread()?
        {
            self.persist_bound();
        }
        if housekeeping || bounded {
            self.prune_sightings_and_writes();
        } else {
            self.hold_bounding_sightings();
        }
        Ok(())
    }

    /// Replaces the records held here with the stored set as it is now,
    /// without a revoked record whose notice passed at this moment. Returns
    /// whether that bound removed anything.
    fn reread(&mut self) -> Result<bool, StoreError> {
        self.sightings = read_sightings(&self.directory);
        let stamp = set_stamp(&self.directory);
        match read_pairing_set(&self.directory) {
            Ok(Some(blob)) => {
                self.records = decode_pairing_records(&blob)
                    .map_err(|_error| StoreError::Unreadable)?
                    .records;
            }
            Ok(None) => self.records.clear(),
            Err(_error) => return Err(StoreError::Unreadable),
        }
        self.followed = Some(stamp);
        Ok(drop_outlived_revocations(&mut self.records, (self.clock)()))
    }

    /// Writes the set after the notice's bound changed it. A refused write
    /// is tried again by the next judgement; a program that only reads may
    /// have no right to write.
    fn persist_bound(&mut self) {
        if let Err(error) = self.persist() {
            refineid_dev_errors::report!(Rapp, "outlived notice not written", error);
        }
    }

    /// Prune stale sightings and incomplete writes in this profile.
    fn prune_sightings_and_writes(&mut self) {
        let now_ms = (self.clock)();
        let records = &self.records;
        keep_sightings(&self.directory, now_ms, &|pair_id, sighting| {
            bounds_an_offer(records, now_ms, pair_id, sighting)
        });
        self.sightings = read_sightings(&self.directory);
        remove_stopped_writes(&self.directory, now_ms);
        housekeeping_done(&self.directory);
    }

    /// Holds only the card sightings that bound an offer, as a judgement
    /// would leave them, without touching their files.
    fn hold_bounding_sightings(&mut self) {
        let now_ms = (self.clock)();
        let records = &self.records;
        self.sightings
            .retain(|(pair_id, sighting)| bounds_an_offer(records, now_ms, *pair_id, *sighting));
    }

    /// Writes the current record set through to the protected file.
    fn persist(&mut self) -> Result<(), CredentialStoreError> {
        let blob = encode_pairing_records(self.records.iter())
            .map_err(|_error| CredentialStoreError::PairingNotEncodable)?;
        write_pairing_set(&self.directory, &blob)?;
        self.followed = Some(set_stamp(&self.directory));
        Ok(())
    }

    /// Re-reads the stored set, applies `change`, and writes it, under the
    /// set's lock, so no other process writes between the read and the write.
    fn change(
        &mut self,
        change: impl FnOnce(&mut Vec<PairingRecord>, &Path) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        {
            let _lock = lock_set(&self.directory).map_err(|_| StoreError::WriteRefused)?;
            let _ = self.reread()?;
            change(&mut self.records, &self.directory)?;
            drop_outlived_revocations(&mut self.records, (self.clock)());
            self.persist().map_err(|_error| StoreError::WriteRefused)?;
            if self.confirming.as_ref().is_some_and(|pending| {
                !self.records.iter().any(|entry| {
                    entry.pair_id() == pending.pair && entry.state() == PairingState::Unconfirmed
                })
            }) {
                self.confirming = None;
            }
        }
        self.prune_sightings_and_writes();
        Ok(())
    }
}

impl PairingStore for ProtectedPairingStore {
    /// Stores the record; a pairing stored answers the notice that an
    /// earlier build's pairing was removed.
    fn insert(&mut self, record: PairingRecord) -> Result<(), StoreError> {
        let mut pending = None;
        self.change(|records, directory| {
            let pair_id = record.pair_id();
            // Always take the set lock first, so a concurrent cleanup
            // cannot be mistaken for a second confirming writer.
            if record.state() == PairingState::Unconfirmed {
                pending = Some(Confirmation {
                    pair: pair_id,
                    _lock: confirmation_lock(directory)
                        .map_err(|_| StoreError::WriteRefused)?
                        .ok_or(StoreError::WriteRefused)?,
                });
            }
            // The sole confirming writer can also retire an earlier writer's
            // abandoned record, even if this store loaded before it exited.
            records.retain(|entry| {
                entry.pair_id() != pair_id
                    && (pending.is_none() || entry.state() != PairingState::Unconfirmed)
            });
            records.push(record);
            Ok(())
        })?;
        if pending.is_some() {
            self.confirming = pending;
        }
        remove_earlier_pairing_notice(&self.directory);
        self.earlier_pairing_removed = false;
        Ok(())
    }

    fn get(&self, pair_id: PairId) -> Result<&PairingRecord, StoreError> {
        self.records
            .iter()
            .find(|entry| entry.pair_id() == pair_id)
            .ok_or(StoreError::Unknown)
    }

    fn update(
        &mut self,
        pair_id: PairId,
        change: &mut dyn FnMut(&mut PairingRecord),
    ) -> Result<(), StoreError> {
        let owner = self
            .confirming
            .as_ref()
            .is_some_and(|lease| lease.pair == pair_id);
        self.change(|records, _| {
            let record = records
                .iter_mut()
                .find(|entry| entry.pair_id() == pair_id)
                .ok_or(StoreError::Unknown)?;
            if record.state() == PairingState::Unconfirmed && !owner {
                return Err(StoreError::WriteRefused);
            }
            change(record);
            Ok(())
        })
    }

    fn pair_ids(&self) -> Vec<PairId> {
        self.records
            .iter()
            .rev()
            .map(PairingRecord::pair_id)
            .collect()
    }

    /// Removing a pairing also drops its card sighting.
    fn remove(&mut self, pair_id: PairId) -> Result<(), StoreError> {
        // A failed rollback must still release ownership for the next load.
        let owner = self.confirming.take_if(|lease| lease.pair == pair_id);
        self.change(|records, _| {
            let index = records
                .iter()
                .position(|entry| entry.pair_id() == pair_id)
                .ok_or(StoreError::Unknown)?;
            if records[index].state() == PairingState::Unconfirmed && owner.is_none() {
                return Err(StoreError::WriteRefused);
            }
            records.remove(index);
            Ok(())
        })
    }

    fn card_sighting(&self, pair_id: PairId) -> Option<CardSighting> {
        self.sightings
            .iter()
            .find(|(sighted, _)| *sighted == pair_id)
            .map(|(_, sighting)| *sighting)
    }

    /// Replaces the pairing's own sighting file whole; no other pairing's
    /// file is read or written.
    fn record_card_sighting(
        &mut self,
        pair_id: PairId,
        sighting: CardSighting,
    ) -> Result<(), StoreError> {
        write_sighting(&self.directory, pair_id, sighting)
            .map_err(|_error| StoreError::WriteRefused)?;
        self.sightings.retain(|(sighted, _)| *sighted != pair_id);
        self.sightings.push((pair_id, sighting));
        Ok(())
    }

    /// Removes the pairing's own sighting file; one that cannot be removed
    /// is read back by the next refresh, and the identity it names ages out
    /// over the grace.
    fn drop_card_sighting(&mut self, pair_id: PairId) {
        remove_sighting(&self.directory, pair_id);
        self.sightings.retain(|(sighted, _)| *sighted != pair_id);
    }
}

/// The directory under the user's local application data that holds the set.
const PROFILE_DIRECTORY: &str = "RefineID";
/// The protected pairing set.
#[cfg(windows)]
const PAIRING_SET_FILE: &str = "pairing-set.dpapi";
/// The file whose exclusive lock every change to the set holds.
///
/// The app, the agent and the card module each re-read the set, change it
/// and write it back. The lock keeps one from writing back a set it read
/// before another stored a record, which would lose that record.
const PAIRING_SET_LOCK_FILE: &str = "pairing-set.lock";

/// A live pairing can wait for the other endpoint's storage confirmation
/// across several simultaneous loads by the watcher, browsers and UI.
/// The OS releases the lock even if the pairing process exits abruptly.
#[derive(Debug)]
struct Confirmation {
    pair: PairId,
    _lock: std::fs::File,
}

fn open_lock(directory: &Path, name: &str) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(directory)?;
    let mut options = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        // Older consumers may still try to unlink a live lock during cleanup.
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    options
        .create(true)
        .write(true)
        .truncate(false)
        .open(directory.join(name))
}

fn lock_set(directory: &Path) -> std::io::Result<std::fs::File> {
    let file = open_lock(directory, PAIRING_SET_LOCK_FILE)?;
    file.lock()?;
    Ok(file)
}

/// There is one selected phone in this profile. Competing attempts can
/// discover different phones, but only one can commit a replacement.
fn confirmation_lock(directory: &Path) -> std::io::Result<Option<std::fs::File>> {
    try_lock(directory, "pairing-confirmation.lock")
}

fn try_lock(directory: &Path, name: &str) -> std::io::Result<Option<std::fs::File>> {
    let file = open_lock(directory, name)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// The directory of the last card a session heard present for each
/// pairing, one unprotected file per pairing: nothing in it is secret.
const CARD_SIGHTINGS_DIRECTORY: &str = "card-sightings";
/// The extension of one pairing's sighting file.
const SIGHTING_EXTENSION: &str = "sighting";
/// The suffix of the temporary file a write fills before the rename.
const PARTIAL_SUFFIX: &str = "partial";
/// How old a temporary file is before it counts as left by a stopped write:
/// far longer than any write, so no write in progress is taken.
const STOPPED_WRITE_AGE_MS: u64 = 60_000;
/// The purpose the set is protected for: a DPAPI blob protected for anything
/// else does not unprotect as a pairing set.
#[cfg(windows)]
const PAIRING_SET_ENTROPY: &[u8] = b"fi.refineid.windows.rapp-pairing-set.v1";
/// The name of an unprotected plaintext copy of the set.
#[cfg(windows)]
const UNPROTECTED_COPY_FILE: &str = "pairing_set.blob";
/// The generic credential that held an unprotected copy of the set.
#[cfg(windows)]
const UNPROTECTED_CREDENTIAL_TARGET: &str = "RefineID_RAPP_Pairing_Set";

/// The notice that a pairing an earlier build stored was removed, until a
/// pairing is stored again. It is empty: its presence is the notice.
const EARLIER_PAIRING_NOTICE: &str = "earlier-pairing-removed";
/// Old log and development agent copies. The pipe accepts only the
/// installed agent under Program Files. Both pairing locks remain in use.
const EARLIER_BUILD_FILES: &[&str] = &["agent.log", "bin"];

/// Each profile directory this process kept house in, with the stamp its
/// set's file had when it last did.
static HOUSEKEPT: Mutex<Vec<(PathBuf, SetStamp)>> = Mutex::new(Vec::new());

/// Whether a look at `directory`, whose set's file has `stamp`, keeps
/// house: this process never kept house there, or the set changed since.
fn housekeeping_due(directory: &Path, stamp: SetStamp) -> bool {
    !HOUSEKEPT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|(kept, at)| kept == directory && *at == stamp)
}

/// Records that this process kept house in `directory` at its set's file
/// as it is now.
fn housekeeping_done(directory: &Path) {
    let stamp = set_stamp(directory);
    let mut kept = HOUSEKEPT.lock().unwrap_or_else(PoisonError::into_inner);
    match kept.iter_mut().find(|(kept, _)| kept == directory) {
        Some((_, at)) => *at = stamp,
        None => kept.push((directory.to_path_buf(), stamp)),
    }
}

/// Forgets that this process kept house in `directory`, as a new process
/// would.
#[cfg(all(test, windows))]
fn forget_housekeeping(directory: &Path) {
    HOUSEKEPT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|(kept, _)| kept != directory);
}

/// Whether `sighting` of `pair_id` bounds an offer at `now_ms`: it has not
/// lapsed and its pairing among `records` serves.
fn bounds_an_offer(
    records: &[PairingRecord],
    now_ms: u64,
    pair_id: PairId,
    sighting: CardSighting,
) -> bool {
    !sighting.lapsed_at(now_ms)
        && records
            .iter()
            .any(|record| record.pair_id() == pair_id && record.serves())
}

/// Removes [`EARLIER_BUILD_FILES`] from `directory`. One that cannot be
/// removed now is tried again at the next load.
fn remove_earlier_build_files(directory: &Path) {
    for name in EARLIER_BUILD_FILES {
        let path = directory.join(name);
        let removed = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match removed {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                let kind = error.kind();
                refineid_dev_errors::report!(Rapp, "earlier build's file not removed", kind);
            }
        }
    }
}

/// Leaves the notice that an earlier build's pairing was removed. A notice
/// that cannot be written leaves the user with the plain no-pairing status.
fn leave_earlier_pairing_notice(directory: &Path) {
    if let Err(error) = replace_file(directory, EARLIER_PAIRING_NOTICE, &[]) {
        refineid_dev_errors::report!(Rapp, "pairing notice not written", error);
    }
}

/// Removes the notice once a pairing is stored.
fn remove_earlier_pairing_notice(directory: &Path) {
    match std::fs::remove_file(directory.join(EARLIER_PAIRING_NOTICE)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            let kind = error.kind();
            refineid_dev_errors::report!(Rapp, "pairing notice not removed", kind);
        }
    }
}

/// The user's local application data directory for `RefineID`.
pub fn profile_directory() -> Result<PathBuf, CredentialStoreError> {
    std::env::var_os("LOCALAPPDATA")
        .map(|local| PathBuf::from(local).join(PROFILE_DIRECTORY))
        .ok_or(CredentialStoreError::ProfileUnavailable)
}

/// Windows directory notification for the current pairing and sightings.
///
/// The pairing set and its sighting files
/// are replaced atomically. Watch names, including the sighting subdirectory.
/// A notification is only a wake-up. Always re-read the protected store.
#[cfg(windows)]
#[derive(Debug)]
pub struct PairingChanges(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl PairingChanges {
    /// Arm before checking the store to cover a concurrent replace or delete.
    #[must_use]
    pub fn arm() -> Option<Self> {
        Self::watch(&profile_directory().ok()?)
    }

    fn watch(directory: &Path) -> Option<Self> {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FindFirstChangeNotificationW,
        };
        if !is_real_directory(directory) {
            return None;
        }
        let path: Vec<_> = directory.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: NUL-terminated path lives through the call and Windows
        // does not retain its address. Only success produces an owner.
        let handle = unsafe {
            FindFirstChangeNotificationW(
                path.as_ptr(),
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    /// Return true on a rearmed change, false at the deadline. Errors require a new watch.
    ///
    /// # Errors
    /// Returns the Windows error if waiting or rearming the notification fails.
    pub fn wait(&mut self, bound: std::time::Duration) -> std::io::Result<bool> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::Storage::FileSystem::FindNextChangeNotification;
        use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
        let millis = u32::try_from(bound.as_millis())
            .unwrap_or(INFINITE)
            .min(INFINITE - 1);
        // SAFETY: this object exclusively owns the open change handle.
        match unsafe { WaitForSingleObject(self.0, millis) } {
            WAIT_TIMEOUT => Ok(false),
            // SAFETY: re-arm only after receiving this handle's signal.
            WAIT_OBJECT_0 if unsafe { FindNextChangeNotification(self.0) != 0 } => Ok(true),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

#[cfg(windows)]
impl Drop for PairingChanges {
    fn drop(&mut self) {
        // SAFETY: the uniquely owned notification handle is closed once.
        unsafe {
            windows_sys::Win32::Storage::FileSystem::FindCloseChangeNotification(self.0);
        }
    }
}

/// Overwrites `path` with zeroes (when it is a regular non-reparse file) and
/// removes it. Never follows symlinks or directory junctions.
#[cfg(windows)]
fn wipe_and_remove_file(path: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        return Ok(());
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
        let len = usize::try_from(meta.len()).unwrap_or(0);
        if len > 0 {
            let zeros = vec![0u8; len];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Returns `true` when `path` exists as a real (non-reparse) directory.
#[cfg(windows)]
fn is_real_directory(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    })
}

/// Deletes every unprotected copy of a pairing set, without reading it.
///
/// A copy in `directory` or the generic credential, both this user's, must
/// go: one that cannot be deleted fails the load. A machine-wide copy in
/// `%ProgramData%` that cannot be deleted belongs to another account, which
/// deletes it at its own load; this user has no right to. Neither directory
/// nor file is followed across NTFS junctions or symlinks.
#[cfg(windows)]
fn remove_unprotected_copies(directory: &Path) -> Result<(), CredentialStoreError> {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredDeleteW};

    if is_real_directory(directory) {
        wipe_and_remove_file(&directory.join(UNPROTECTED_COPY_FILE))
            .map_err(|_| CredentialStoreError::UnprotectedCopyRemains)?;
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        let machine_dir = PathBuf::from(program_data).join(PROFILE_DIRECTORY);
        if is_real_directory(&machine_dir) {
            let _another_accounts_copy_is_not_ours_to_delete =
                wipe_and_remove_file(&machine_dir.join(UNPROTECTED_COPY_FILE));
        }
    }
    let target = wide(UNPROTECTED_CREDENTIAL_TARGET);
    // SAFETY: `target` is a NUL-terminated UTF-16 string that outlives the
    // call.
    let deleted = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    // SAFETY: read immediately after the failing call.
    if deleted == 0 && unsafe { GetLastError() } != ERROR_NOT_FOUND {
        return Err(CredentialStoreError::UnprotectedCopyRemains);
    }
    Ok(())
}

#[cfg(not(windows))]
const fn remove_unprotected_copies(_directory: &Path) -> Result<(), CredentialStoreError> {
    Err(CredentialStoreError::UnsupportedPlatform)
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(core::iter::once(0)).collect()
}

/// A DPAPI output buffer, wiped and released with `LocalFree`.
#[cfg(windows)]
struct DpapiOutput(windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB);

#[cfg(windows)]
impl DpapiOutput {
    const fn empty() -> Self {
        Self(
            windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: core::ptr::null_mut(),
            },
        )
    }

    fn bytes(&self) -> Result<&[u8], CredentialStoreError> {
        let length = usize::try_from(self.0.cbData)
            .map_err(|_error| CredentialStoreError::InvalidStoredPairing)?;
        if length == 0 {
            return Ok(&[]);
        }
        if self.0.pbData.is_null() {
            return Err(CredentialStoreError::InvalidStoredPairing);
        }
        // SAFETY: DPAPI reports `cbData` readable bytes at the non-null
        // `pbData` it allocated, which this value owns until drop.
        Ok(unsafe { core::slice::from_raw_parts(self.0.pbData, length) })
    }
}

#[cfg(windows)]
impl Drop for DpapiOutput {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::LocalFree;
        use zeroize::Zeroize as _;

        if self.0.pbData.is_null() {
            return;
        }
        // SAFETY: DPAPI allocated `cbData` bytes at `pbData` with
        // `LocalAlloc`; they are wiped, then released exactly once.
        unsafe {
            if let Ok(length) = usize::try_from(self.0.cbData) {
                core::slice::from_raw_parts_mut(self.0.pbData, length).zeroize();
            }
            LocalFree(self.0.pbData.cast());
        }
    }
}

/// The `CRYPT_INTEGER_BLOB` view of `bytes` DPAPI reads as input: a null
/// pointer for an empty buffer, as Windows expects.
///
/// The structure's pointer is mutable by declaration only; `CryptProtectData`
/// and `CryptUnprotectData` read their input and entropy and never write
/// them, so the cast from a shared slice writes through nothing.
#[cfg(windows)]
fn input_blob(
    bytes: &[u8],
) -> Result<windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB, CredentialStoreError> {
    Ok(
        windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(bytes.len())
                .map_err(|_error| CredentialStoreError::InvalidStoredPairing)?,
            pbData: if bytes.is_empty() {
                core::ptr::null_mut()
            } else {
                bytes.as_ptr().cast_mut()
            },
        },
    )
}

/// Protects `plain` to the current user under the pairing-set entropy.
#[cfg(windows)]
fn protect(plain: &[u8]) -> Result<Vec<u8>, CredentialStoreError> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Cryptography::{CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData};

    let input = input_blob(plain)?;
    let entropy = input_blob(PAIRING_SET_ENTROPY)?;
    let mut output = DpapiOutput::empty();
    // SAFETY: `input` and `entropy` describe live buffers that DPAPI only
    // reads; `output` receives an allocation it then owns.
    let protected = unsafe {
        CryptProtectData(
            &raw const input,
            core::ptr::null(),
            &raw const entropy,
            core::ptr::null(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output.0,
        )
    };
    if protected == 0 {
        // SAFETY: read immediately after the failing call.
        let code = unsafe { GetLastError() };
        return Err(CredentialStoreError::Protection { code });
    }
    Ok(output.bytes()?.to_vec())
}

/// Unprotects a blob [`protect`] wrote for the current user.
#[cfg(windows)]
fn unprotect(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, CredentialStoreError> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let input = input_blob(protected)?;
    let entropy = input_blob(PAIRING_SET_ENTROPY)?;
    let mut output = DpapiOutput::empty();
    // SAFETY: as in `protect`; DPAPI writes no description through the
    // null description pointer.
    let unprotected = unsafe {
        CryptUnprotectData(
            &raw const input,
            core::ptr::null_mut(),
            &raw const entropy,
            core::ptr::null(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output.0,
        )
    };
    if unprotected == 0 {
        // SAFETY: read immediately after the failing call.
        let code = unsafe { GetLastError() };
        return Err(CredentialStoreError::Protection { code });
    }
    Ok(Zeroizing::new(output.bytes()?.to_vec()))
}

/// A temporary file name for `file` no other write uses: two stores writing
/// at once each fill their own file, and the later rename wins whole.
fn partial_file_name(file: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};

    static WRITES: AtomicU64 = AtomicU64::new(0);
    let write = WRITES.fetch_add(1, Ordering::Relaxed);
    format!("{file}.{}.{write}.{PARTIAL_SUFFIX}", std::process::id())
}

/// Replaces the file `file` in `directory` with `bytes` whole, through a
/// temporary file of its own and a rename.
fn replace_file(directory: &Path, file: &str, bytes: &[u8]) -> Result<(), CredentialStoreError> {
    use std::io::Write as _;

    std::fs::create_dir_all(directory).map_err(|error| CredentialStoreError::file(&error))?;
    let partial = directory.join(partial_file_name(file));
    let written = std::fs::File::create_new(&partial).and_then(|mut opened| {
        opened.write_all(bytes)?;
        opened.sync_all()
    });
    if let Err(error) = written {
        let _ = std::fs::remove_file(&partial);
        return Err(CredentialStoreError::file(&error));
    }
    std::fs::rename(&partial, directory.join(file)).map_err(|error| {
        let _ = std::fs::remove_file(&partial);
        CredentialStoreError::file(&error)
    })
}

/// The name of `pair_id`'s sighting file: the pair identifier in
/// hexadecimal.
fn sighting_file_name(pair_id: PairId) -> String {
    use core::fmt::Write as _;

    let mut name = String::new();
    for byte in pair_id.as_bytes() {
        // Writing into a String cannot fail.
        let _ = write!(name, "{byte:02x}");
    }
    name.push('.');
    name.push_str(SIGHTING_EXTENSION);
    name
}

/// The card sightings recorded in `directory`, one per pairing file. A
/// file that is unreadable or not a sighting holds none, and is left as it
/// is: the offer it bounded lapses until a session hears the card again.
fn read_sightings(directory: &Path) -> Vec<(PairId, CardSighting)> {
    let Ok(files) = std::fs::read_dir(directory.join(CARD_SIGHTINGS_DIRECTORY)) else {
        return Vec::new();
    };
    files
        .filter_map(Result::ok)
        .map(|file| file.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == SIGHTING_EXTENSION)
        })
        .filter_map(|path| std::fs::read(path).ok())
        .filter_map(|bytes| decode_sighting(&bytes).ok())
        .collect()
}

/// Removes from `directory` every sighting file `keep` refuses and every file
/// that is not a sighting; a file that cannot be removed is judged again next
/// time. A temporary file of a write in progress stays.
fn keep_sightings(directory: &Path, now_ms: u64, keep: &dyn Fn(PairId, CardSighting) -> bool) {
    let sightings = directory.join(CARD_SIGHTINGS_DIRECTORY);
    remove_stopped_writes(&sightings, now_ms);
    let Ok(files) = std::fs::read_dir(&sightings) else {
        return;
    };
    for path in files.filter_map(Result::ok).map(|file| file.path()) {
        if is_partial(&path) {
            continue;
        }
        let kept = std::fs::read(&path)
            .ok()
            .and_then(|bytes| decode_sighting(&bytes).ok())
            .is_some_and(|(pair_id, sighting)| keep(pair_id, sighting));
        if !kept {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Whether `path` names a temporary file a write fills before the rename.
fn is_partial(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == PARTIAL_SUFFIX)
}

/// Removes from `directory` the temporary files of writes that stopped: a
/// crash between filling one and the rename leaves what it was about to store.
fn remove_stopped_writes(directory: &Path, now_ms: u64) {
    let Ok(files) = std::fs::read_dir(directory) else {
        return;
    };
    for file in files.filter_map(Result::ok) {
        let path = file.path();
        if !is_partial(&path) {
            continue;
        }
        let written_ms = file
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|since| u64::try_from(since.as_millis()).ok());
        if written_ms.is_none_or(|at_ms| now_ms.saturating_sub(at_ms) >= STOPPED_WRITE_AGE_MS) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Replaces `pair_id`'s sighting file in `directory` with `sighting`.
fn write_sighting(
    directory: &Path,
    pair_id: PairId,
    sighting: CardSighting,
) -> Result<(), CredentialStoreError> {
    replace_file(
        &directory.join(CARD_SIGHTINGS_DIRECTORY),
        &sighting_file_name(pair_id),
        &encode_sighting(pair_id, sighting),
    )
}

/// Removes `pair_id`'s sighting file from `directory`; one that cannot be
/// removed offers nothing without its pairing.
fn remove_sighting(directory: &Path, pair_id: PairId) {
    let _ = std::fs::remove_file(
        directory
            .join(CARD_SIGHTINGS_DIRECTORY)
            .join(sighting_file_name(pair_id)),
    );
}

/// Protects the serialized pairing set and replaces the stored file with it.
#[cfg(windows)]
fn write_pairing_set(directory: &Path, blob: &[u8]) -> Result<(), CredentialStoreError> {
    replace_file(directory, PAIRING_SET_FILE, &protect(blob)?)
}

#[cfg(not(windows))]
const fn write_pairing_set(_directory: &Path, _blob: &[u8]) -> Result<(), CredentialStoreError> {
    Err(CredentialStoreError::UnsupportedPlatform)
}

/// The protected set's file in `directory` as it looks now.
#[cfg(windows)]
fn set_stamp(directory: &Path) -> SetStamp {
    std::fs::metadata(directory.join(PAIRING_SET_FILE))
        .ok()
        .map(|metadata| {
            (
                metadata.len(),
                metadata.modified().ok(),
                metadata.created().ok(),
            )
        })
}

#[cfg(not(windows))]
const fn set_stamp(_directory: &Path) -> SetStamp {
    None
}

/// Reads and unprotects the serialized pairing set, if one has been stored.
#[cfg(windows)]
fn read_pairing_set(directory: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, CredentialStoreError> {
    let protected = match std::fs::read(directory.join(PAIRING_SET_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(CredentialStoreError::file(&error)),
    };
    unprotect(&protected).map(Some)
}

#[cfg(not(windows))]
const fn read_pairing_set(
    _directory: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, CredentialStoreError> {
    Err(CredentialStoreError::UnsupportedPlatform)
}

/// Deletes this user's stored pairing set and every unprotected copy.
/// Deleting an absent set succeeds.
///
/// # Errors
///
/// Fails when the protected file or an unprotected copy of this user's
/// exists and cannot be removed, or when this build is not running on
/// Windows.
pub fn delete_pairing_set() -> Result<(), CredentialStoreError> {
    let directory = profile_directory()?;
    #[cfg(windows)]
    let _lock = lock_set(&directory).map_err(|error| CredentialStoreError::file(&error))?;
    delete_pairing_set_in(&directory)
}

#[cfg(windows)]
fn delete_pairing_set_in(directory: &Path) -> Result<(), CredentialStoreError> {
    remove_unprotected_copies(directory)?;
    match std::fs::remove_file(directory.join(PAIRING_SET_FILE)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(CredentialStoreError::file(&error)),
    }
    match std::fs::remove_dir_all(directory.join(CARD_SIGHTINGS_DIRECTORY)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CredentialStoreError::file(&error)),
    }
}

#[cfg(not(windows))]
const fn delete_pairing_set_in(_directory: &Path) -> Result<(), CredentialStoreError> {
    Err(CredentialStoreError::UnsupportedPlatform)
}

/// Shared identifier for synthetic pairing tests.
#[cfg(test)]
pub const TEST_PAIR: PairId = PairId::from_array(*b"synthetic pair 1");

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test scaffolding is constructed to be infallible"
)]
mod sighting_tests {
    use refineid_rapp::CertificateFingerprint;
    use refineid_rapp_core::ids::PairId;
    use refineid_rapp_core::presence::CardSighting;

    use super::{
        CARD_SIGHTINGS_DIRECTORY, PARTIAL_SUFFIX, STOPPED_WRITE_AGE_MS, keep_sightings,
        read_sightings, remove_sighting, remove_stopped_writes, sighting_file_name, write_sighting,
    };

    /// A synthetic pair identifier.
    const PAIR: PairId = PairId::from_array(*b"synthetic pair 1");
    /// Another synthetic pair identifier.
    const OTHER_PAIR: PairId = PairId::from_array(*b"synthetic pair 2");
    /// A synthetic card fingerprint.
    const CARD: CertificateFingerprint =
        CertificateFingerprint::from_array(*b"the fingerprint of a known card.");
    /// The wall-clock time the card is heard present.
    const HEARD_AT_MS: u64 = 1_700_000_000_000;
    /// A later time the card is heard present again.
    const HEARD_AGAIN_AT_MS: u64 = 1_700_000_010_000;

    /// A directory of this test's own, removed when it ends.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("refineid-sightings-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sorted(mut sightings: Vec<(PairId, CardSighting)>) -> Vec<(PairId, CardSighting)> {
        sightings.sort_by_key(|(pair_id, _)| *pair_id);
        sightings
    }

    #[test]
    fn each_pairing_keeps_its_own_sighting() {
        let scratch = Scratch::new("per-pairing");
        assert!(read_sightings(&scratch.0).is_empty());
        let first = CardSighting::new(CARD, HEARD_AT_MS);
        let again = CardSighting::new(CARD, HEARD_AGAIN_AT_MS);
        write_sighting(&scratch.0, PAIR, first).unwrap();
        write_sighting(&scratch.0, OTHER_PAIR, first).unwrap();
        write_sighting(&scratch.0, PAIR, again).unwrap();
        assert_eq!(
            sorted(read_sightings(&scratch.0)),
            vec![(PAIR, again), (OTHER_PAIR, first)]
        );
        remove_sighting(&scratch.0, PAIR);
        assert_eq!(read_sightings(&scratch.0), vec![(OTHER_PAIR, first)]);
    }

    #[test]
    fn a_judgement_keeps_only_what_it_approves_and_takes_foreign_files() {
        let scratch = Scratch::new("judgement");
        let first = CardSighting::new(CARD, HEARD_AT_MS);
        write_sighting(&scratch.0, PAIR, first).unwrap();
        write_sighting(&scratch.0, OTHER_PAIR, first).unwrap();
        let directory = scratch.0.join(CARD_SIGHTINGS_DIRECTORY);
        let foreign = directory.join("foreign.sighting");
        std::fs::write(&foreign, b"not a sighting").unwrap();
        keep_sightings(&scratch.0, HEARD_AT_MS, &|pair_id, _| pair_id == OTHER_PAIR);
        assert_eq!(read_sightings(&scratch.0), vec![(OTHER_PAIR, first)]);
        assert!(!foreign.exists());
        keep_sightings(&scratch.0, HEARD_AT_MS, &|_, _| false);
        assert!(read_sightings(&scratch.0).is_empty());
    }

    #[test]
    fn a_temporary_file_stays_while_young_and_leaves_when_its_write_stopped() {
        let scratch = Scratch::new("stopped");
        std::fs::create_dir_all(&scratch.0).unwrap();
        let partial = scratch.0.join(format!("set.1.1.{PARTIAL_SUFFIX}"));
        std::fs::write(&partial, b"a stopped write").unwrap();
        let written_ms = std::fs::metadata(&partial)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let written_ms = u64::try_from(written_ms).unwrap();
        remove_stopped_writes(&scratch.0, written_ms);
        assert!(partial.exists());
        remove_stopped_writes(&scratch.0, written_ms + STOPPED_WRITE_AGE_MS);
        assert!(!partial.exists());
    }

    #[test]
    fn a_sighting_file_that_does_not_decode_is_left_and_holds_none() {
        let scratch = Scratch::new("foreign");
        let directory = scratch.0.join(CARD_SIGHTINGS_DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        let foreign = directory.join(sighting_file_name(PAIR));
        std::fs::write(&foreign, b"not a sighting").unwrap();
        write_sighting(&scratch.0, OTHER_PAIR, CardSighting::new(CARD, HEARD_AT_MS)).unwrap();
        assert_eq!(
            read_sightings(&scratch.0),
            vec![(OTHER_PAIR, CardSighting::new(CARD, HEARD_AT_MS))]
        );
        assert_eq!(std::fs::read(&foreign).unwrap(), b"not a sighting");
    }
}

#[cfg(all(test, windows))]
#[allow(
    clippy::expect_used,
    reason = "Windows-only test module helpers panic on fixture setup failure"
)]
mod tests {
    use refineid_rapp::CertificateFingerprint;
    use refineid_rapp_core::ids::PairId;
    use refineid_rapp_core::presence::CardSighting;
    use refineid_rapp_core::store::{
        PairingRecord, PairingState, PairingStore, StoreError, forget_pairing, revoke_pairing,
    };

    /// Records for the Windows pairing store tests.
    mod test_records {
        use refineid_cms::x509::OwnedCert;
        use refineid_rapp::noise::x25519_public_key;
        use refineid_rapp::{
            DisplayName, EndpointRole, PairRecord, ProfileName, X25519_KEY_SIZE,
            compute_grants_hash,
        };
        use refineid_rapp_core::ids::PairId;
        use refineid_rapp_core::store::PairingRecord;
        use refineid_rapp_core::store::{REVOCATION_NOTICE_DAYS, REVOCATION_NOTICE_MS};

        /// A synthetic requester static private key.
        pub const REQUESTER_PRIVATE: [u8; X25519_KEY_SIZE] = *b"synthetic requester private key.";
        /// A synthetic custodian static private key.
        const CUSTODIAN_PRIVATE: [u8; X25519_KEY_SIZE] = *b"synthetic custodian private key.";
        /// A synthetic certificate standing in for a holder's.
        pub const CERTIFICATE: &[u8] = include_bytes!("../../refineid-rapp-cli/src/mock_cert.der");
        /// The pairing creation time the fixtures record.
        pub const CREATED_AT_MS: u64 = 1_700_000_000_000;
        /// One day in milliseconds.
        const DAY_MS: u64 = REVOCATION_NOTICE_MS / REVOCATION_NOTICE_DAYS;
        /// Six days after creation: short of the revocation notice's bound.
        pub const DAY_6_MS: u64 = CREATED_AT_MS + REVOCATION_NOTICE_MS - DAY_MS;
        /// Eight days after creation: past it.
        pub const DAY_8_MS: u64 = CREATED_AT_MS + REVOCATION_NOTICE_MS + DAY_MS;
        /// The fixtures' pairing.
        pub const PAIR: PairId = super::super::TEST_PAIR;

        /// The fixtures' pairing `pair_id`, created at `created_at_ms`.
        pub fn bare_record(pair_id: PairId, created_at_ms: u64) -> PairingRecord {
            let profiles = vec![ProfileName::Authentication];
            let keys = PairRecord::new(
                pair_id,
                EndpointRole::Requester,
                REQUESTER_PRIVATE,
                x25519_public_key(&REQUESTER_PRIVATE),
                x25519_public_key(&CUSTODIAN_PRIVATE),
                compute_grants_hash(&profiles).expect("grants hash"),
                profiles,
                DisplayName::parse("Phone".to_owned()).expect("a display name"),
                created_at_ms,
            )
            .expect("record");
            PairingRecord::new(keys, "iOS".to_owned()).expect("requester fixture")
        }

        /// The fixtures' certificate, parsed.
        pub fn certificate() -> OwnedCert {
            OwnedCert::from_der(CERTIFICATE).expect("certificate")
        }

        /// [`PAIR`], created at [`CREATED_AT_MS`].
        pub fn paired_record() -> PairingRecord {
            bare_record(PAIR, CREATED_AT_MS)
        }
    }

    use self::test_records::{
        CREATED_AT_MS, DAY_6_MS, DAY_8_MS, PAIR, REQUESTER_PRIVATE, bare_record, certificate,
        paired_record,
    };
    use super::{
        CARD_SIGHTINGS_DIRECTORY, EARLIER_BUILD_FILES, EARLIER_PAIRING_NOTICE, PAIRING_SET_FILE,
        PAIRING_SET_LOCK_FILE, ProtectedPairingStore, UNPROTECTED_COPY_FILE, delete_pairing_set_in,
        encode_pairing_records, forget_housekeeping, input_blob, lock_set, protect,
        sighting_file_name, unprotect, write_pairing_set, write_sighting,
    };

    /// Load from a fresh process with today's clock.
    fn load_from(
        directory: std::path::PathBuf,
    ) -> Result<ProtectedPairingStore, crate::CredentialStoreError> {
        forget_housekeeping(&directory);
        ProtectedPairingStore::load_with(directory, refineid_rapp_core::clock::unix_time_ms)
    }

    /// The store in `directory`, its clock reading `clock`, as a process
    /// that just started loads it.
    fn load_at(directory: &std::path::Path, clock: super::Clock) -> ProtectedPairingStore {
        forget_housekeeping(directory);
        reload_at(directory, clock)
    }

    /// The store in `directory`, its clock reading `clock`, loaded again by
    /// a process that loaded it before.
    fn reload_at(directory: &std::path::Path, clock: super::Clock) -> ProtectedPairingStore {
        ProtectedPairingStore::load_with(directory.to_path_buf(), clock).expect("load")
    }

    const fn at_creation() -> u64 {
        CREATED_AT_MS
    }

    const fn at_day_6() -> u64 {
        DAY_6_MS
    }

    const fn at_day_8() -> u64 {
        DAY_8_MS
    }

    /// Whether the set stored in `directory`, unprotected, holds the
    /// certificate's bytes anywhere.
    fn stored_set_holds_the_certificate(directory: &std::path::Path) -> bool {
        let protected = std::fs::read(directory.join(PAIRING_SET_FILE)).expect("stored");
        let plain = unprotect(&protected).expect("unprotected");
        plain
            .as_slice()
            .windows(test_records::CERTIFICATE.len())
            .any(|window| window == test_records::CERTIFICATE)
    }

    /// A sighting of the fixtures' certificate heard at `heard_at_ms`.
    fn sighting(heard_at_ms: u64) -> CardSighting {
        CardSighting::new(
            CertificateFingerprint::of_certificate(&certificate().to_der()),
            heard_at_ms,
        )
    }
    /// Several stored pairings.
    const STORED_PAIRS: &[PairId] = &[
        FIRST_PAIR,
        SECOND_PAIR,
        PairId::from_array(*b"synthetic pair 3"),
        PairId::from_array(*b"synthetic pair 4"),
    ];
    const FIRST_PAIR: PairId = PairId::from_array(*b"synthetic pair 1");
    const SECOND_PAIR: PairId = PairId::from_array(*b"synthetic pair 2");

    /// A synthetic payload that is not a DPAPI blob.
    const NOT_PROTECTED: &[u8] = b"not a DPAPI blob";

    /// A directory of its own for one test, removed when the test ends.
    struct TestDirectory(std::path::PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "refineid-pairing-store-test-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn record(pair_id: PairId) -> PairingRecord {
        record_created_at(pair_id, CREATED_AT_MS)
    }

    /// The fixtures' pairing as created at `created_at_ms`.
    fn record_created_at(pair_id: PairId, created_at_ms: u64) -> PairingRecord {
        bare_record(pair_id, created_at_ms)
    }

    fn pending_record(pair_id: PairId) -> PairingRecord {
        use refineid_rapp::{
            EncodedPairRecord, WireValue, decode_deterministic_cbor, encode_deterministic_cbor,
        };
        let serving = record(pair_id);
        let wire = refineid_rapp::encode_pair_record(serving.serving_record().expect("serving"))
            .expect("encode");
        let WireValue::Map(mut fields) =
            decode_deterministic_cbor(wire.as_bytes()).expect("record")
        else {
            unreachable!("expected a record")
        };
        fields.insert("storage_confirmed".to_owned(), WireValue::Bool(false));
        let stored = EncodedPairRecord::from_stored(
            encode_deterministic_cbor(&WireValue::Map(fields)).expect("encode"),
        );
        PairingRecord::new(
            refineid_rapp::decode_pair_record(&stored).expect("pending record"),
            "iOS".to_owned(),
        )
        .expect("requester fixture")
    }

    #[test]
    fn the_agent_loading_between_storage_and_confirmation_does_not_remove_a_live_pairing() {
        let directory = TestDirectory::new("live-confirmation");
        let mut writer = load_at(&directory.0, at_creation);
        writer.insert(pending_record(FIRST_PAIR)).expect("pending");
        let mut observer = load_at(&directory.0, at_creation);
        assert!(observer.usable_pairing().is_none());
        assert_eq!(
            observer.update(FIRST_PAIR, &mut |_| {}),
            Err(StoreError::WriteRefused)
        );
        assert_eq!(observer.remove(FIRST_PAIR), Err(StoreError::WriteRefused));
        writer
            .update(FIRST_PAIR, &mut |pending| {
                assert_eq!(pending.state(), PairingState::Unconfirmed);
                *pending = record(FIRST_PAIR);
            })
            .expect("pairing survived simultaneous load");
        assert!(
            load_at(&directory.0, at_creation)
                .usable_pairing()
                .is_some()
        );
    }

    #[test]
    fn the_first_load_after_a_pairing_writer_exits_removes_only_unconfirmed_keys() {
        let directory = TestDirectory::new("abandoned-confirmation");
        let mut writer = load_at(&directory.0, at_creation);
        writer.insert(record(SECOND_PAIR)).expect("old pairing");
        writer.insert(pending_record(FIRST_PAIR)).expect("pending");
        drop(writer);
        assert_eq!(
            load_at(&directory.0, at_creation).pair_ids(),
            vec![SECOND_PAIR]
        );
    }

    #[test]
    fn a_second_writer_retires_an_abandoned_confirmation_even_if_already_open() {
        let directory = TestDirectory::new("next-confirmation");
        let mut next = load_at(&directory.0, at_creation);
        let mut writer = load_at(&directory.0, at_creation);
        writer.insert(pending_record(FIRST_PAIR)).expect("first");
        assert!(next.insert(pending_record(SECOND_PAIR)).is_err());
        drop(writer);
        next.insert(pending_record(SECOND_PAIR)).expect("second");
        let observer = load_at(&directory.0, at_creation);
        assert_eq!(observer.pair_ids(), vec![SECOND_PAIR]);
        assert!(observer.usable_pairing().is_none());
    }

    #[test]
    fn readers_skip_recovery_while_a_writer_holds_the_set() {
        let directory = TestDirectory::new("busy-set");
        let mut writer = load_at(&directory.0, at_creation);
        writer.insert(record(SECOND_PAIR)).expect("old pairing");
        writer.insert(pending_record(FIRST_PAIR)).expect("pending");
        drop(writer);
        let lock = lock_set(&directory.0).expect("busy");
        let observer = load_at(&directory.0, at_creation);
        assert_eq!(
            observer.usable_pairing().expect("old pairing").pair_id(),
            SECOND_PAIR
        );
        assert_eq!(observer.pair_ids(), vec![FIRST_PAIR, SECOND_PAIR]);
        drop(lock);
        assert_eq!(
            load_at(&directory.0, at_creation).pair_ids(),
            vec![SECOND_PAIR]
        );
    }

    #[test]
    fn failed_rollback_releases_ownership_and_readers_do_not_require_write_access() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = TestDirectory::new("failed-rollback");
        let mut writer = load_at(&directory.0, at_creation);
        writer.insert(record(SECOND_PAIR)).expect("old pairing");
        writer.insert(pending_record(FIRST_PAIR)).expect("pending");
        let unavailable = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(directory.0.join(PAIRING_SET_LOCK_FILE))
            .expect("deny access");
        assert!(writer.remove(FIRST_PAIR).is_err());
        let observer = load_at(&directory.0, at_creation);
        assert_eq!(
            observer.usable_pairing().expect("old pairing").pair_id(),
            SECOND_PAIR
        );
        drop(unavailable);
        assert_eq!(
            load_at(&directory.0, at_creation).pair_ids(),
            vec![SECOND_PAIR]
        );
    }

    #[test]
    fn a_protected_blob_unprotects_to_itself_and_not_in_plain_sight() {
        let plain = b"synthetic pairing set";
        let protected = protect(plain).expect("protect");
        assert!(
            !protected
                .windows(plain.len())
                .any(|window| window == plain.as_slice())
        );
        assert_eq!(unprotect(&protected).expect("unprotect").as_slice(), plain);
    }

    /// A synthetic stored set in no format any build writes.
    const NO_KNOWN_FORMAT: &[u8] = b"synthetic set in no known format";
    /// A synthetic set with a later RAPP stamp.
    const SUPERSEDED_SET: &[u8] = b"RAPP-pair-set\x01\0\0\0\0";
    const FUTURE_SET: &[u8] = b"RAPP-pair-set\x63\x0c\x1f";

    /// Stores `plain`, protected, as the set in `directory`.
    fn store_protected(directory: &std::path::Path, plain: &[u8]) {
        std::fs::write(
            directory.join(PAIRING_SET_FILE),
            protect(plain).expect("protect"),
        )
        .expect("stored");
    }

    #[test]
    fn a_set_this_build_cannot_decode_is_removed_and_the_user_told_to_pair_again() {
        let directory = TestDirectory::new("undecodable");
        store_protected(&directory.0, NO_KNOWN_FORMAT);
        let store = load_from(directory.0.clone()).expect("load");
        assert!(store.is_empty());
        assert!(store.earlier_pairing_removed());
        assert!(!directory.0.join(PAIRING_SET_FILE).exists());
        assert!(directory.0.join(EARLIER_PAIRING_NOTICE).exists());
        let reloaded = load_from(directory.0.clone()).expect("reload");
        assert!(reloaded.earlier_pairing_removed());
    }

    #[test]
    fn a_set_a_later_build_wrote_is_kept() {
        let directory = TestDirectory::new("later");
        store_protected(&directory.0, FUTURE_SET);
        assert!(load_from(directory.0.clone()).is_err());
        assert!(directory.0.join(PAIRING_SET_FILE).exists());
        assert!(!directory.0.join(EARLIER_PAIRING_NOTICE).exists());
    }

    #[test]
    fn a_set_with_an_earlier_stamp_is_removed_with_a_pair_again_notice() {
        let directory = TestDirectory::new("earlier");
        store_protected(&directory.0, SUPERSEDED_SET);
        let store = load_from(directory.0.clone()).expect("load");
        assert!(store.is_empty());
        assert!(store.earlier_pairing_removed());
        assert!(!directory.0.join(PAIRING_SET_FILE).exists());
    }

    #[test]
    fn a_loader_waits_for_a_writer_replacing_a_superseded_set() {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        use std::time::Duration;

        const CHECK_WAIT: Duration = Duration::from_millis(100);
        let directory = TestDirectory::new("replacing-superseded");
        store_protected(&directory.0, SUPERSEDED_SET);
        let writer = lock_set(&directory.0).expect("writer lock");
        let (starting, started) = channel();
        let (finished, result) = channel();
        let path = directory.0.clone();
        let loader = std::thread::spawn(move || {
            starting.send(()).expect("started");
            let loaded = load_at(&path, at_creation);
            finished.send(()).expect("finished");
            assert!(loaded.get(PAIR).is_ok());
            assert_eq!(loaded.card_sighting(PAIR), Some(sighting(CREATED_AT_MS)));
            assert!(!loaded.earlier_pairing_removed());
        });
        started.recv().expect("loader started");
        assert_eq!(
            result.recv_timeout(CHECK_WAIT),
            Err(RecvTimeoutError::Timeout)
        );
        let current = encode_pairing_records([paired_record()].iter()).expect("encode");
        write_pairing_set(&directory.0, &current).expect("replace");
        write_sighting(&directory.0, PAIR, sighting(CREATED_AT_MS)).expect("sighted");
        drop(writer);
        loader.join().expect("loader");
        let reloaded = load_at(&directory.0, at_creation);
        assert!(reloaded.get(PAIR).is_ok());
        assert_eq!(reloaded.card_sighting(PAIR), Some(sighting(CREATED_AT_MS)));
    }

    #[test]
    fn an_unavailable_lock_prevents_cleanup_but_allows_reading_a_current_set() {
        let directory = TestDirectory::new("unavailable-lock");
        std::fs::create_dir(directory.0.join(PAIRING_SET_LOCK_FILE)).expect("block lock");
        store_protected(&directory.0, SUPERSEDED_SET);
        assert!(load_from(directory.0.clone()).is_err());
        assert!(directory.0.join(PAIRING_SET_FILE).exists());
        assert!(!directory.0.join(EARLIER_PAIRING_NOTICE).exists());
        let current = encode_pairing_records([paired_record()].iter()).expect("encode");
        store_protected(&directory.0, &current);
        assert!(load_at(&directory.0, at_creation).get(PAIR).is_ok());
    }

    #[test]
    fn directory_observation_reports_replacement_and_forgetting_between_processes() {
        // Use the same binary as a second Windows user-process with a
        // throwaway profile. No generated record crosses the command line.
        const PARENT_PID: &str = "REFINEID_TEST_OBSERVED_PROCESS";
        if let Ok(parent) = std::env::var(PARENT_PID) {
            let pid = parent.parse::<u32>().expect("test parent");
            let path =
                std::env::temp_dir().join(format!("refineid-pairing-store-test-changes-{pid}"));
            let mut writer = load_from(path.clone()).expect("writer");
            if writer.usable_pairing().is_none() {
                writer
                    .insert(record_created_at(
                        FIRST_PAIR,
                        refineid_rapp_core::clock::unix_time_ms(),
                    ))
                    .expect("pair");
            } else {
                delete_pairing_set_in(&path).expect("forget");
            }
            return;
        }
        let directory = TestDirectory::new("changes");
        let mut reader = load_from(directory.0.clone()).expect("reader");
        for paired in [true, false] {
            let mut watch = super::PairingChanges::watch(&directory.0).expect("notification");
            assert!(!watch.wait(std::time::Duration::ZERO).expect("timeout"));
            let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .arg("directory_observation_reports_replacement_and_forgetting_between_processes")
                .env(PARENT_PID, std::process::id().to_string())
                .output()
                .expect("run second process");
            assert!(child.status.success());
            assert!(
                watch
                    .wait(std::time::Duration::from_secs(1))
                    .expect("change")
            );
            assert!(reader.pairing_changed());
            reader.follow().expect("follow");
            assert!(!reader.pairing_changed());
            assert_eq!(reader.usable_pairing().is_some(), paired);
        }
    }

    #[test]
    fn storing_a_pairing_answers_the_notice() {
        let directory = TestDirectory::new("notice");
        store_protected(&directory.0, NO_KNOWN_FORMAT);
        let mut store = load_from(directory.0.clone()).expect("load");
        store
            .insert(record_created_at(
                FIRST_PAIR,
                refineid_rapp_core::clock::unix_time_ms(),
            ))
            .expect("insert");
        assert!(!store.earlier_pairing_removed());
        assert!(!directory.0.join(EARLIER_PAIRING_NOTICE).exists());
        assert!(
            !load_from(directory.0.clone())
                .expect("reload")
                .earlier_pairing_removed()
        );
    }

    #[test]
    fn what_earlier_builds_left_goes_and_what_this_build_uses_stays() {
        let directory = TestDirectory::new("earlier-files");
        for name in EARLIER_BUILD_FILES {
            std::fs::write(directory.0.join(name), b"synthetic").expect("written");
        }
        let agent_copies = directory.0.join("bin");
        let _ = std::fs::remove_file(&agent_copies);
        std::fs::create_dir_all(agent_copies.join("old")).expect("bin");
        std::fs::write(agent_copies.join("old").join("agent.exe"), b"synthetic").expect("copy");
        let kept = directory.0.join("trusted-lists");
        std::fs::create_dir_all(&kept).expect("kept");
        load_from(directory.0.clone()).expect("load");
        for name in EARLIER_BUILD_FILES {
            assert!(!directory.0.join(name).exists(), "{name} is removed");
        }
        assert!(kept.exists());
    }

    #[test]
    fn a_blob_protected_for_another_purpose_does_not_unprotect() {
        assert!(unprotect(NOT_PROTECTED).is_err());
    }

    #[test]
    fn an_empty_input_is_passed_as_a_null_pointer() {
        let blob = input_blob(&[]).expect("blob");
        assert_eq!(blob.cbData, 0);
        assert!(blob.pbData.is_null());
    }

    #[test]
    fn a_set_survives_a_reload_protected() {
        let directory = TestDirectory::new("reload");
        let pair_id = FIRST_PAIR;
        let mut store = load_from(directory.0.clone()).expect("load");
        assert!(store.is_empty());
        for &stored in STORED_PAIRS {
            store
                .insert(record_created_at(
                    stored,
                    refineid_rapp_core::clock::unix_time_ms(),
                ))
                .expect("insert");
        }

        let on_disk = std::fs::read(directory.0.join(PAIRING_SET_FILE)).expect("file written");
        assert!(
            !on_disk
                .windows(REQUESTER_PRIVATE.len())
                .any(|window| window == REQUESTER_PRIVATE)
        );

        let mut reloaded = load_from(directory.0.clone()).expect("reload");
        assert_eq!(reloaded.len(), STORED_PAIRS.len());
        assert_eq!(reloaded.get(pair_id).expect("stored").pair_id(), pair_id);
        for &stored in STORED_PAIRS {
            reloaded.remove(stored).expect("remove");
        }
        assert!(
            load_from(directory.0.clone())
                .expect("reload after remove")
                .is_empty()
        );
        delete_pairing_set_in(&directory.0).expect("delete");
        assert!(!directory.0.join(PAIRING_SET_FILE).exists());
    }

    #[test]
    fn a_change_is_never_written_over_a_set_that_cannot_be_read() {
        let directory = TestDirectory::new("unreadable");
        let first = FIRST_PAIR;
        let second = SECOND_PAIR;
        let mut store = load_from(directory.0.clone()).expect("load");
        store.insert(record(first)).expect("insert");
        let stored = directory.0.join(PAIRING_SET_FILE);
        let before = std::fs::read(&stored).expect("stored");
        std::fs::write(&stored, NOT_PROTECTED).expect("corrupt");

        assert_eq!(store.insert(record(second)), Err(StoreError::Unreadable));
        assert_eq!(std::fs::read(&stored).expect("still there"), NOT_PROTECTED);
        std::fs::write(&stored, before).expect("restore");
    }

    #[test]
    fn the_stored_bytes_hold_no_certificate() {
        let directory = TestDirectory::new("no-certificate");
        let mut store = load_at(&directory.0, at_creation);
        store.insert(paired_record()).expect("insert");
        store
            .record_card_sighting(PAIR, sighting(CREATED_AT_MS))
            .expect("sighting");
        assert!(!stored_set_holds_the_certificate(&directory.0));
        assert!(
            load_at(&directory.0, at_day_6)
                .get(PAIR)
                .expect("stored")
                .serves()
        );
    }

    #[test]
    fn a_record_this_computer_revoked_leaves_the_store_and_one_the_phone_revoked_stands_a_while() {
        let directory = TestDirectory::new("revoked-records");
        let mut store = load_at(&directory.0, at_creation);
        store.insert(paired_record()).expect("insert");
        revoke_pairing(&mut store, PAIR, false, CREATED_AT_MS).expect("revoke");
        assert!(store.get(PAIR).is_err());

        store.insert(paired_record()).expect("insert");
        store.revoke_by_peer(PAIR).expect("revoke");
        let reloaded = load_at(&directory.0, at_day_6);
        assert_eq!(
            reloaded.get(PAIR).expect("told").state(),
            PairingState::Revoked { by_peer: true }
        );
        assert!(load_at(&directory.0, at_day_8).get(PAIR).is_err());
    }

    #[test]
    fn a_sighting_leaves_with_its_record_and_when_it_lapsed() {
        let directory = TestDirectory::new("sightings");
        let file = directory
            .0
            .join(CARD_SIGHTINGS_DIRECTORY)
            .join(sighting_file_name(PAIR));

        let mut store = load_at(&directory.0, at_creation);
        store.insert(paired_record()).expect("insert");
        store
            .record_card_sighting(PAIR, sighting(CREATED_AT_MS))
            .expect("sighted");
        assert!(file.exists());
        let reloaded = load_at(&directory.0, at_day_6);
        assert!(reloaded.card_sighting(PAIR).is_none());
        assert!(!file.exists(), "a lapsed sighting is not kept");

        let mut store = load_at(&directory.0, at_creation);
        store
            .record_card_sighting(PAIR, sighting(CREATED_AT_MS))
            .expect("sighted");
        store.revoke_by_peer(PAIR).expect("revoke");
        assert!(!file.exists(), "a revoked pairing keeps no sighting");

        store.insert(paired_record()).expect("insert");
        store
            .record_card_sighting(PAIR, sighting(CREATED_AT_MS))
            .expect("sighted");
        forget_pairing(&mut store, PAIR).expect("forget");
        assert!(!file.exists(), "a forgotten pairing keeps no sighting");
    }

    #[test]
    fn a_follower_sees_what_another_store_wrote_and_reads_an_unchanged_set_once() {
        let directory = TestDirectory::new("follow");
        let mut follower = load_at(&directory.0, at_creation);
        let mut writer = load_at(&directory.0, at_creation);
        writer.insert(paired_record()).expect("insert");
        follower.follow().expect("followed");
        assert!(follower.get(PAIR).is_ok(), "a pairing stored elsewhere");
        writer
            .record_card_sighting(PAIR, sighting(CREATED_AT_MS))
            .expect("sighted");
        follower.follow().expect("followed");
        assert!(follower.card_sighting(PAIR).is_some(), "a sighting");
        // An unchanged set is not read again: one that no longer
        // unprotects goes unnoticed until its file changes.
        let stamp = follower.followed;
        follower.follow().expect("an unchanged set");
        assert_eq!(follower.followed, stamp);
        forget_pairing(&mut writer, PAIR).expect("forget");
        follower.follow().expect("followed");
        assert!(
            follower.usable_pairing().is_none(),
            "a pairing forgotten elsewhere"
        );
    }

    #[test]
    fn a_process_keeps_house_at_its_first_load_alone() {
        let directory = TestDirectory::new("housekeeping");
        let copy = directory.0.join(UNPROTECTED_COPY_FILE);
        let mut store = load_at(&directory.0, at_creation);
        store.insert(paired_record()).expect("insert");
        std::fs::write(&copy, b"plaintext set").expect("copy");
        let reloaded = reload_at(&directory.0, at_creation);
        assert_eq!(reloaded.len(), 1);
        assert!(copy.exists(), "a later load keeps no house");
        load_at(&directory.0, at_creation);
        assert!(!copy.exists(), "the next process keeps house");
    }

    #[test]
    fn a_lapsed_sighting_is_not_held_between_housekeepings() {
        let directory = TestDirectory::new("held-sightings");
        let file = directory
            .0
            .join(CARD_SIGHTINGS_DIRECTORY)
            .join(sighting_file_name(PAIR));
        let mut store = load_at(&directory.0, at_creation);
        store.insert(paired_record()).expect("insert");
        store
            .record_card_sighting(PAIR, sighting(CREATED_AT_MS))
            .expect("sighted");
        assert!(
            reload_at(&directory.0, at_creation)
                .card_sighting(PAIR)
                .is_some()
        );
        assert!(
            reload_at(&directory.0, at_day_6)
                .card_sighting(PAIR)
                .is_none()
        );
        assert!(file.exists(), "a later load removes no file");
        assert!(
            load_at(&directory.0, at_day_6)
                .card_sighting(PAIR)
                .is_none()
        );
        assert!(!file.exists(), "the next process removes it");
    }

    #[test]
    fn a_record_stored_once_survives_another_store_writing_meanwhile() {
        // One store adds pairings, each exactly once, as the app stores a
        // new pairing; another store over the same directory keeps
        // rewriting the set, as the agent does. No pairing may be lost.
        const ADDED: u8 = 30;
        const REWRITES: usize = 60;
        const WRITERS: usize = 2;
        let directory = TestDirectory::new("concurrent");
        let start = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
        let rewriter = {
            let path = directory.0.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                let mut store = load_from(path).expect("load");
                start.wait();
                for _ in 0..REWRITES {
                    store.insert(record(SECOND_PAIR)).expect("rewrite");
                }
            })
        };
        let mut adder = load_from(directory.0.clone()).expect("load");
        start.wait();
        for index in 0..ADDED {
            let mut id = *b"added pairing   ";
            let last = id.last_mut().expect("an identifier has bytes");
            *last = index;
            adder.insert(record(PairId::from_array(id))).expect("add");
        }
        rewriter.join().expect("rewriter");
        let reloaded = load_from(directory.0.clone()).expect("reload");
        assert_eq!(reloaded.len(), usize::from(ADDED) + 1);
    }

    #[test]
    fn an_unprotected_copy_in_the_profile_is_deleted_unread() {
        let directory = TestDirectory::new("copy");
        let copy = directory.0.join(UNPROTECTED_COPY_FILE);
        std::fs::write(&copy, b"plaintext set").expect("copy");
        let store = load_from(directory.0.clone()).expect("load");
        assert!(store.is_empty());
        assert!(!copy.exists());
    }
}
