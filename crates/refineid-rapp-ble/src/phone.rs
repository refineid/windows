// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows transport policy for one RAPP peer. Discovery can fall back to
//! GATT. Once a session starts, all work stays on its original transport.

#[cfg(windows)]
use crate::{gatt::BleLink, link::AdvertiserAddress, scan::ScanError};
use refineid_rapp::BinaryFrame;
use refineid_rapp_core::engine::{
    PairingCandidateSource, PairingConnection, Requester, Session, SessionError,
};
use refineid_rapp_core::ids::PairId;
use refineid_rapp_core::offer::BootstrapAnswer;
use refineid_rapp_core::store::{PairingRecord, PairingStore};
use refineid_rapp_core::stream::{self, DialCause, StreamError, dial_session_until};
use refineid_rapp_core::transport::{FrameTransport, TcpFrameTransport, TransportError};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

/// A fixed transport for a single pairing ceremony or authenticated session.
#[derive(Debug)]
pub enum PhoneLink {
    /// Stream profile, preferred on the local network.
    Network(TcpFrameTransport),
    /// A Bluetooth LE GATT connection to one advertiser.
    #[cfg(windows)]
    Bluetooth(Box<BleLink>),
}

impl PhoneLink {
    fn link(&self) -> &dyn FrameTransport {
        match self {
            Self::Network(link) => link,
            #[cfg(windows)]
            Self::Bluetooth(link) => link.as_ref(),
        }
    }

    fn link_mut(&mut self) -> &mut dyn FrameTransport {
        match self {
            Self::Network(link) => link,
            #[cfg(windows)]
            Self::Bluetooth(link) => link.as_mut(),
        }
    }
}

impl FrameTransport for PhoneLink {
    fn handoff_requested(&self) -> bool {
        self.link().handoff_requested()
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        self.link_mut().send_frame(frame)
    }
    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        self.link_mut().receive_frame()
    }
    fn pending_frame(&mut self, deadline: Instant) -> Result<Option<BinaryFrame>, TransportError> {
        self.link_mut().pending_frame(deadline)
    }
    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
        self.link_mut().set_receive_deadline(deadline)
    }
    fn profile(&self) -> &str {
        self.link().profile()
    }
    fn candidate_id(&self) -> &str {
        self.link().candidate_id()
    }
}

/// Why the requester could not reach a paired phone.
#[derive(Clone, Copy, Debug)]
pub enum ReachError {
    /// The local Bluetooth scan could not run.
    #[cfg(windows)]
    Scan(ScanError),
    /// No candidate accepted the connection in this search.
    NotReached,
    /// The peer explicitly withdrew its service (RAPP §4.5).
    Withdrawn,
    /// The pairing, local policy or authenticated peer ended this attempt.
    Pairing(SessionError),
}

impl core::fmt::Display for ReachError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(windows)]
            Self::Scan(error) => write!(formatter, "{error}"),
            Self::NotReached => formatter.write_str("the paired phone was not reached"),
            Self::Withdrawn => formatter.write_str("the phone withdrew its service"),
            Self::Pairing(error) => write!(formatter, "{error}"),
        }
    }
}

impl core::error::Error for ReachError {}

impl ReachError {
    /// Another bounded discovery round may help. An unavailable radio
    /// should not prevent a later network announcement on a PC without BLE.
    #[must_use]
    pub const fn discovery_missed(self) -> bool {
        match self {
            Self::NotReached => true,
            #[cfg(windows)]
            Self::Scan(_) => true,
            Self::Pairing(_) | Self::Withdrawn => false,
        }
    }
}

/// Open a single authenticated session within the caller's discovery window.
///
/// No operation is submitted here. Neither a rejected session nor a failed
/// operation can trigger another attempt over a different link.
///
/// # Errors
/// Returns a discovery, withdrawal or session error.
pub fn connect<Store: PairingStore>(
    requester: &mut Requester<Store>,
    pair_id: PairId,
    budget: Duration,
    cause: DialCause,
) -> Result<Session<PhoneLink>, ReachError> {
    if budget.is_zero() || requester.withdrawn() {
        return Err(ReachError::NotReached);
    }
    let withdrawn = refineid_rapp_core::view::is_withdrawn(pair_id);
    if withdrawn && cause == DialCause::ConsumerRequest {
        return Err(ReachError::Withdrawn);
    }
    let record = requester
        .store()
        .get(pair_id)
        .ok()
        .and_then(PairingRecord::serving_record)
        .ok_or(ReachError::Pairing(SessionError::NotPaired))?;
    // Session discovery is concurrent. GATT routing only follows an IP
    // miss. A computer without a radio still gets the entire IP window.
    #[cfg(windows)]
    let budget = budget.min(crate::reach::SCAN_WINDOW);
    #[cfg(windows)]
    let deadline = Instant::now() + budget;
    #[cfg(windows)]
    let radio = crate::scan::Scan::start(withdrawn);
    let error = match dial_session_until(record, &[], budget, cause, &|| requester.withdrawn()) {
        Ok(link) => {
            #[cfg(windows)]
            drop(radio);
            return requester
                .connect(pair_id, PhoneLink::Network(link))
                .map_err(ReachError::Pairing);
        }
        Err(error) => error,
    };
    if requester.withdrawn() {
        return Err(ReachError::Pairing(SessionError::Withdrawn));
    }
    if !matches!(
        error,
        StreamError::Unreachable | StreamError::NotDue | StreamError::Withdrawn
    ) {
        return Err(ReachError::NotReached);
    }
    #[cfg(windows)]
    {
        let key = refineid_rapp::RoutingKey::derive(record).map_err(|_| ReachError::NotReached)?;
        let withdrawal = requester.withdrawal();
        let stopped = || {
            withdrawal
                .as_ref()
                .is_some_and(refineid_rapp_core::engine::Withdrawal::is_raised)
        };
        if error == StreamError::Withdrawn && !withdrawn {
            if let Ok(visible) = radio.and_then(|scan| scan.collect_until(Instant::now(), &stopped))
            {
                refineid_rapp_core::view::remember_bluetooth(
                    pair_id,
                    visible.into_iter().map(|phone| phone.address.to_string()),
                );
            }
            return Err(ReachError::Withdrawn);
        }
        let visible = radio.and_then(|scan| scan.collect_until(deadline, &stopped));
        if visible.is_err() && error == StreamError::Withdrawn {
            return Err(ReachError::Withdrawn);
        }
        crate::reach::reach(
            pair_id,
            &key,
            [visible],
            cause,
            |_| {},
            &stopped,
            |link| requester.connect(pair_id, PhoneLink::Bluetooth(Box::new(link))),
        )
    }
    #[cfg(not(windows))]
    if error == StreamError::Withdrawn {
        Err(ReachError::Withdrawn)
    } else {
        Err(ReachError::NotReached)
    }
}

/// One endpoint from a search. Code-attempt accounting remains in the
/// shared requester, including when a phone advertises on both transports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// DNS-SD service instance.
    Network(String),
    /// Address seen advertising the RAPP service.
    #[cfg(windows)]
    Bluetooth(AdvertiserAddress),
}

/// Gather once on both transports, then try IP first. The same candidate
/// ledger deduplicates offers and makes a single decision about the code.
pub struct PairingServices<Stopped: Fn() -> bool> {
    network: stream::PairingServices<Stopped>,
    #[cfg(windows)]
    radio: Radio,
}

#[cfg(windows)]
struct Radio {
    deadline: Instant,
    scan_window: Duration,
    receive_deadline: Duration,
}

impl<Stopped: Fn() -> bool> core::fmt::Debug for PairingServices<Stopped> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PairingServices")
            .finish_non_exhaustive()
    }
}

impl<Stopped: Fn() -> bool> PairingServices<Stopped> {
    /// Bound both searches to the lifetime of the pairing offer.
    pub fn new(
        search: Duration,
        browse_window: Duration,
        receive_deadline: Duration,
        stopped: Stopped,
    ) -> Self {
        Self {
            network: stream::PairingServices::new(search, browse_window, receive_deadline, stopped),
            #[cfg(windows)]
            radio: Radio {
                deadline: Instant::now() + search,
                scan_window: browse_window,
                receive_deadline,
            },
        }
    }
}

impl<Stopped: Fn() -> bool> PairingCandidateSource for PairingServices<Stopped> {
    type Endpoint = Endpoint;
    type Transport = PhoneLink;

    fn stopped(&self) -> bool {
        self.network.stopped()
    }

    fn discover(&mut self) -> Option<Vec<Endpoint>> {
        if self.stopped() {
            return None;
        }
        #[cfg(windows)]
        let radio = {
            let now = Instant::now();
            let until = self.radio.deadline.min(now + self.radio.scan_window);
            if now >= until {
                return None;
            }
            crate::scan::Scan::start(false)
                .ok()
                .map(|scan| (scan, until))
        };
        let found = self.network.discover()?.into_iter().map(Endpoint::Network);
        #[cfg(windows)]
        let found = {
            let nearby = radio
                .and_then(|(scan, until)| scan.collect_until(until, &|| self.stopped()).ok())
                .unwrap_or_default();
            found.chain(
                nearby
                    .into_iter()
                    .map(|phone| Endpoint::Bluetooth(phone.address)),
            )
        };
        (!self.stopped()).then(|| found.collect())
    }

    fn open(&mut self, endpoint: &Endpoint) -> Option<PairingConnection<PhoneLink>> {
        if self.stopped() {
            return None;
        }
        match endpoint {
            Endpoint::Network(instance) => Some(match self.network.open(instance)? {
                PairingConnection::Offer(link, offer) => {
                    PairingConnection::Offer(PhoneLink::Network(link), offer)
                }
                PairingConnection::Busy(busy) => PairingConnection::Busy(busy),
                PairingConnection::VersionMismatch => PairingConnection::VersionMismatch,
            }),
            #[cfg(windows)]
            Endpoint::Bluetooth(address) => {
                let link = BleLink::open_until(
                    *address,
                    stream::DialPurpose::Pairing,
                    self.radio.receive_deadline,
                    DialCause::ConsumerRequest,
                    &|| self.stopped(),
                )
                .ok()?;
                if self.stopped() {
                    return None;
                }
                match link.read_bootstrap() {
                    Err(crate::gatt::BleLinkError::Offer(
                        refineid_rapp_core::offer::OfferError::UnsupportedVersion,
                    )) => Some(PairingConnection::VersionMismatch),
                    Err(_) => None,
                    Ok(BootstrapAnswer::Offer(offer)) => Some(PairingConnection::Offer(
                        PhoneLink::Bluetooth(Box::new(link)),
                        offer,
                    )),
                    Ok(BootstrapAnswer::Busy(busy)) => Some(PairingConnection::Busy(busy)),
                }
            }
        }
    }

    fn bootstrap_again(&mut self, transport: &mut PhoneLink) -> Option<BootstrapAnswer> {
        if self.stopped() {
            return None;
        }
        match transport {
            PhoneLink::Network(link) => self.network.bootstrap_again(link),
            #[cfg(windows)]
            PhoneLink::Bluetooth(link) => link.read_bootstrap().ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const WINDOW: Duration = Duration::from_secs(3);

    #[test]
    fn a_cancelled_or_expired_search_never_starts_either_transport() {
        let mut stopped = PairingServices::new(WINDOW, WINDOW, WINDOW, || true);
        assert!(stopped.discover().is_none());
        let mut expired = PairingServices::new(Duration::ZERO, WINDOW, WINDOW, || false);
        assert!(expired.discover().is_none());
        assert!(expired.discover().is_none());
    }
}
