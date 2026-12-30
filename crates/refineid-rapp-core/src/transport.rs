// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The transport-profile contract of RAPP v26.11.2 section 2.2.
//!
//! A transport delivers bounded binary frames in order, reports EOF, the
//! receive deadline and failure distinctly, and names the registered
//! transport profile both endpoints bind into their handshakes. Nothing
//! here contributes identity: every channel runs the RAPP Noise handshake on
//! top, and an already encrypted underlay changes nothing.
//!
//! Two implementations ship with the crate: an in-memory pair for loopback
//! conformance tests, and the length-prefixed byte-stream framing of the
//! stream profile `fi.refineid.stream` (section 2.2.2).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use crate::limits;
pub use refineid_rapp::{BinaryFrame, FrameError};

/// The local byte-stream transport profile name.
pub const STREAM_PROFILE: &str = refineid_rapp::STREAM_PROFILE;

/// How long a frame that has begun to arrive may take to complete: the
/// silence that ends a session (section 8.3).
const FRAME_COMPLETION_LIMIT: Duration =
    Duration::from_millis(refineid_rapp::SESSION_SILENCE_LIMIT_MS);

/// Bytes in the frame length prefix of the byte-stream framing.
const LENGTH_PREFIX_BYTES: usize = size_of::<u16>();

/// Why a frame could not be moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// The peer closed the channel in an orderly way.
    Eof,
    /// The channel failed; no further frames will move.
    Failed,
    /// A frame exceeded [`limits::NOISE_MAX_MESSAGE`] and was refused
    /// before allocation.
    OversizedFrame,
    /// A blocking receive reached its deadline with no frame.
    TimedOut,
    /// The BLE custodian declined `CPace` step 1 with the ATT application
    /// error defined for busy refusal (RAPP v26.12.29 section 4.2). Keep
    /// the connection open to read the next pairing offer.
    Refused,
}

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Eof => write!(f, "transport reached end of file"),
            Self::Failed => write!(f, "transport failed"),
            Self::OversizedFrame => write!(f, "oversized frame"),
            Self::TimedOut => write!(f, "transport timed out"),
            Self::Refused => write!(f, "the peer refused the frame"),
        }
    }
}

impl core::error::Error for TransportError {}

/// Ordered, bounded, reliable frame delivery between two RAPP endpoints.
pub trait FrameTransport {
    /// Sends one frame.
    ///
    /// # Errors
    ///
    /// Fails when the frame is oversized or the channel is unusable.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError>;

    /// Receives the next frame, blocking up to the transport's deadline.
    ///
    /// # Errors
    ///
    /// Fails distinctly on orderly EOF, channel failure, an oversized
    /// incoming frame, or the deadline.
    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError>;

    /// Receive only if a frame has already started. Once started, the
    /// caller’s absolute deadline bounds completion, even for a partial prefix.
    ///
    /// # Errors
    /// Fails on an invalid frame or a closed or unusable channel.
    fn pending_frame(&mut self, deadline: Instant) -> Result<Option<BinaryFrame>, TransportError>;

    /// Sets how long each later receive waits, and returns the deadline it
    /// replaces.
    ///
    /// # Errors
    ///
    /// Fails when the channel cannot take the deadline.
    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError>;

    /// The transport profile name for prologue and parameter echo.
    fn profile(&self) -> &str;

    /// The candidate identifier of the transport's offer entry (section
    /// 4.2).
    fn candidate_id(&self) -> &str;

    /// A local consumer needs this exclusive link. The session owner only
    /// honors this outside operations, while serving the idle receive loop.
    fn handoff_requested(&self) -> bool {
        false
    }
}

/// One side of an in-memory transport pair.
///
/// Loopback tests run the requester and a test proxy on two threads joined
/// by this transport, so protocol behavior is exercised without sockets.
#[derive(Debug)]
pub struct MemoryTransport {
    sender: Sender<Vec<u8>>,
    receiver: Receiver<Vec<u8>>,
    candidate_id: String,
    receive_deadline: Duration,
}

impl MemoryTransport {
    /// Creates a connected transport pair with one candidate identifier.
    #[must_use]
    pub fn pair(candidate_id: &str, receive_deadline: Duration) -> (Self, Self) {
        let (left_sender, right_receiver) = channel();
        let (right_sender, left_receiver) = channel();
        let left = Self {
            sender: left_sender,
            receiver: left_receiver,
            candidate_id: candidate_id.to_owned(),
            receive_deadline,
        };
        let right = Self {
            sender: right_sender,
            receiver: right_receiver,
            candidate_id: candidate_id.to_owned(),
            receive_deadline,
        };
        (left, right)
    }
}

impl FrameTransport for MemoryTransport {
    fn pending_frame(&mut self, _deadline: Instant) -> Result<Option<BinaryFrame>, TransportError> {
        use std::sync::mpsc::TryRecvError;
        match self.receiver.try_recv() {
            Ok(bytes) => BinaryFrame::reconstruct(bytes)
                .map(Some)
                .map_err(|_| TransportError::OversizedFrame),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(TransportError::Eof),
        }
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > limits::NOISE_MAX_MESSAGE {
            return Err(TransportError::OversizedFrame);
        }
        self.sender
            .send(frame.to_vec())
            .map_err(|_| TransportError::Eof)
    }

    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        match self.receiver.recv_timeout(self.receive_deadline) {
            Ok(frame) if frame.len() > limits::NOISE_MAX_MESSAGE => {
                Err(TransportError::OversizedFrame)
            }
            Ok(frame) => Ok(frame),
            Err(RecvTimeoutError::Timeout) => Err(TransportError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => Err(TransportError::Eof),
        }
    }

    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
        Ok(core::mem::replace(&mut self.receive_deadline, deadline))
    }

    fn profile(&self) -> &str {
        STREAM_PROFILE
    }

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
}

impl refineid_rapp::FrameTransport for MemoryTransport {
    type Error = TransportError;

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }

    fn send(&mut self, frame: BinaryFrame) -> Result<(), Self::Error> {
        self.send_frame(frame.as_bytes())
    }

    fn receive(&mut self) -> Result<Option<BinaryFrame>, Self::Error> {
        match self.receive_frame() {
            Ok(bytes) => {
                let frame =
                    BinaryFrame::reconstruct(bytes).map_err(|_| TransportError::OversizedFrame)?;
                Ok(Some(frame))
            }
            Err(TransportError::Eof) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Length-prefixed framing over one TCP stream.
///
/// Each frame is a two-byte big-endian length followed by that many bytes.
/// The length ceiling is [`limits::NOISE_MAX_MESSAGE`], which a two-byte
/// prefix expresses exactly, so an oversized frame is unrepresentable on the
/// wire and a zero length is refused as malformed framing.
#[derive(Debug)]
pub struct TcpFrameTransport {
    stream: TcpStream,
    candidate_id: String,
}

impl TcpFrameTransport {
    /// Wraps a connected stream under a candidate identifier.
    ///
    /// # Errors
    ///
    /// Fails when the receive deadline cannot be applied to the socket.
    pub fn new(
        stream: TcpStream,
        candidate_id: &str,
        receive_deadline: Duration,
    ) -> Result<Self, TransportError> {
        stream
            .set_read_timeout(Some(receive_deadline))
            .map_err(|_| TransportError::Failed)?;
        Ok(Self {
            stream,
            candidate_id: candidate_id.to_owned(),
        })
    }
}

impl FrameTransport for TcpFrameTransport {
    fn pending_frame(&mut self, deadline: Instant) -> Result<Option<BinaryFrame>, TransportError> {
        // The session owns the stream exclusively. Leave even a partial
        // prefix in place for the one length-prefixed decoder.
        self.stream
            .set_nonblocking(true)
            .map_err(|_| TransportError::Failed)?;
        let peek = self.stream.peek(&mut [0u8; LENGTH_PREFIX_BYTES]);
        self.stream
            .set_nonblocking(false)
            .map_err(|_| TransportError::Failed)?;
        match peek {
            Ok(0) => Err(TransportError::Eof),
            Ok(_) => {
                let previous = self
                    .stream
                    .read_timeout()
                    .map_err(|_| TransportError::Failed)?;
                let received = read_stream_frame(&mut PendingRead {
                    stream: &mut self.stream,
                    deadline,
                });
                self.stream
                    .set_read_timeout(previous)
                    .map_err(|_| TransportError::Failed)?;
                BinaryFrame::reconstruct(received?)
                    .map(Some)
                    .map_err(|_| TransportError::OversizedFrame)
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(_) => Err(TransportError::Failed),
        }
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        let length = u16::try_from(frame.len()).map_err(|_| TransportError::OversizedFrame)?;
        if length == 0 || frame.len() > limits::NOISE_MAX_MESSAGE {
            return Err(TransportError::OversizedFrame);
        }
        let prefix = length.to_be_bytes();
        self.stream
            .write_all(&prefix)
            .and_then(|()| self.stream.write_all(frame))
            .map_err(|_| TransportError::Failed)
    }

    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        read_stream_frame(&mut self.stream)
    }

    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
        let replaced = self
            .stream
            .read_timeout()
            .map_err(|_| TransportError::Failed)?
            .unwrap_or(deadline);
        self.stream
            .set_read_timeout(Some(deadline))
            .map_err(|_| TransportError::Failed)?;
        Ok(replaced)
    }

    fn profile(&self) -> &str {
        STREAM_PROFILE
    }

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
}

impl refineid_rapp::FrameTransport for TcpFrameTransport {
    type Error = TransportError;

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }

    fn send(&mut self, frame: BinaryFrame) -> Result<(), Self::Error> {
        self.send_frame(frame.as_bytes())
    }

    fn receive(&mut self) -> Result<Option<BinaryFrame>, Self::Error> {
        match self.receive_frame() {
            Ok(bytes) => {
                let frame =
                    BinaryFrame::reconstruct(bytes).map_err(|_| TransportError::OversizedFrame)?;
                Ok(Some(frame))
            }
            Err(TransportError::Eof) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        self.stream
            .shutdown(std::net::Shutdown::Both)
            .map_err(|_| TransportError::Failed)
    }
}

/// Bound the entire pending frame, including a peer that trickles bytes.
/// A partial frame cannot be resumed after this deadline. The caller ends
/// the session on any error.
struct PendingRead<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for PendingRead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::other("pending frame deadline elapsed"));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

fn read_stream_frame(stream: &mut impl Read) -> Result<Vec<u8>, TransportError> {
    let mut began = None;
    let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
    read_exact_classified(stream, &mut prefix, &mut began)?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if length == 0 {
        return Err(TransportError::Failed);
    }
    let mut frame = vec![0u8; length];
    read_exact_classified(stream, &mut frame, &mut began)?;
    Ok(frame)
}

/// Reads exactly one buffer of a frame, classifying EOF, deadline, and
/// failure. `began` holds when the frame's first byte arrived: before it,
/// the receive deadline reports [`TransportError::TimedOut`] and nothing
/// is lost; after it, the rest of the frame is awaited for at most
/// [`FRAME_COMPLETION_LIMIT`], and an end of stream truncates the frame
/// (section 2.2.2).
fn read_exact_classified(
    stream: &mut impl Read,
    buffer: &mut [u8],
    began: &mut Option<Instant>,
) -> Result<(), TransportError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(if began.is_none() {
                    TransportError::Eof
                } else {
                    TransportError::Failed
                });
            }
            Ok(count) => {
                filled += count;
                began.get_or_insert_with(Instant::now);
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                match began {
                    None => return Err(TransportError::TimedOut),
                    Some(start) if start.elapsed() >= FRAME_COMPLETION_LIMIT => {
                        return Err(TransportError::Failed);
                    }
                    Some(_) => {}
                }
            }
            Err(_) => return Err(TransportError::Failed),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test fixtures are constructed to be infallible"
)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    use super::{FrameTransport, MemoryTransport, TcpFrameTransport, TransportError};

    #[test]
    fn memory_pair_moves_frames_both_ways() {
        let (mut left, mut right) = MemoryTransport::pair("m-1", Duration::ZERO);
        left.send_frame(b"ping").unwrap();
        assert_eq!(right.receive_frame().unwrap(), b"ping");
        right.send_frame(b"pong").unwrap();
        assert_eq!(left.receive_frame().unwrap(), b"pong");
    }

    #[test]
    fn memory_disconnect_is_orderly_eof() {
        let (mut left, right) = MemoryTransport::pair("m-2", Duration::ZERO);
        drop(right);
        assert_eq!(left.receive_frame(), Err(TransportError::Eof));
    }

    #[test]
    fn tcp_framing_round_trips_and_reports_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let deadline = super::FRAME_COMPLETION_LIMIT;
        let client = TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut client = TcpFrameTransport::new(client, "t-1", deadline).unwrap();
        let mut server = TcpFrameTransport::new(server, "t-1", deadline).unwrap();
        assert!(
            server
                .pending_frame(Instant::now() + deadline)
                .unwrap()
                .is_none()
        );
        // The smallest payload for which both prefix bytes must be decoded.
        let payload = [u8::MAX; u8::MAX as usize + 1];
        client.send_frame(&payload).unwrap();
        assert_eq!(server.receive_frame().unwrap(), payload);
        let queued = b"queued before close";
        client.send_frame(queued).unwrap();
        drop(client);
        // Wait for loopback delivery without consuming the frame.
        server
            .stream
            .peek(&mut [0; super::LENGTH_PREFIX_BYTES])
            .unwrap();
        assert_eq!(
            server
                .pending_frame(Instant::now() + deadline)
                .unwrap()
                .unwrap()
                .as_bytes(),
            queued
        );
        assert_eq!(server.receive_frame(), Err(TransportError::Eof));
    }

    #[test]
    fn a_partial_prefix_cannot_block_signing_past_the_drain_budget() {
        use std::io::Write as _;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut server =
            TcpFrameTransport::new(server, "partial", super::FRAME_COMPLETION_LIMIT).unwrap();
        client.write_all(&[0]).unwrap();
        server
            .stream
            .peek(&mut [0; super::LENGTH_PREFIX_BYTES])
            .unwrap();
        let timeout = server.stream.read_timeout().unwrap();
        assert!(server.pending_frame(Instant::now()).is_err());
        assert_eq!(server.stream.read_timeout().unwrap(), timeout);
    }

    #[test]
    fn a_frame_that_has_begun_survives_a_receive_deadline() {
        use std::io::{self, ErrorKind, Read};

        // Script the deadline between prefix and payload. No sleep or
        // assumption about the thread scheduler is needed.
        const PAYLOAD: &[u8] = b"through a timeout";
        struct Interrupted<'a>(Option<&'a [u8]>);
        impl Read for Interrupted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                match self.0.take() {
                    None => {
                        self.0 = Some(PAYLOAD);
                        Err(ErrorKind::TimedOut.into())
                    }
                    Some(mut payload) => payload.read(buffer),
                }
            }
        }
        let mut began = None;
        let mut prefix = [0; super::LENGTH_PREFIX_BYTES];
        assert_eq!(
            super::read_exact_classified(&mut Interrupted(None), &mut prefix, &mut began),
            Err(TransportError::TimedOut)
        );
        let length = u16::try_from(PAYLOAD.len()).unwrap().to_be_bytes();
        super::read_exact_classified(&mut length.as_slice(), &mut prefix, &mut began).unwrap();
        assert_eq!(usize::from(u16::from_be_bytes(prefix)), PAYLOAD.len());
        let mut decoded = [0; PAYLOAD.len()];
        super::read_exact_classified(&mut Interrupted(None), &mut decoded, &mut began).unwrap();
        assert_eq!(decoded, PAYLOAD);
    }

    #[test]
    fn oversized_frames_are_refused() {
        let (mut left, _right) = MemoryTransport::pair("m-3", Duration::ZERO);
        let oversized = vec![0u8; crate::limits::NOISE_MAX_MESSAGE + 1];
        assert_eq!(
            left.send_frame(&oversized),
            Err(TransportError::OversizedFrame)
        );
    }
}
