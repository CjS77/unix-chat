//! Splitting messages that are too large for one frame into encrypted `Chunked` frames.
//!
//! Each chunk is encrypted on its own, so the receiver can authenticate and store every chunk as it arrives instead of
//! buffering the whole message. The chunk header travels inside the encrypted plaintext and is authenticated with it.
//!
//! Chunk plaintext (before encryption):
//! `[u64 BE transfer_id][u16 BE inner msg_type][u64 BE total_size][u32 BE chunk_index][data...]`

use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;

use rand::RngCore;

use crate::crypto;
use crate::error::{ChatError, Result};
use crate::protocol::{self, MAX_MESSAGE_SIZE, MessageType};
use crate::signal;

/// Size of the header that precedes the data in every chunk.
const CHUNK_HEADER_LEN: usize = 8 + 2 + 8 + 4;

/// Largest plaintext payload that still fits in a single frame after encryption.
pub(crate) const MAX_SINGLE_PAYLOAD: usize =
    MAX_MESSAGE_SIZE as usize - crypto::MAX_ENCRYPTION_OVERHEAD;

/// Largest amount of message data carried by one chunk.
const MAX_CHUNK_DATA: usize = MAX_SINGLE_PAYLOAD - CHUNK_HEADER_LEN;

/// Largest `File` message, in plaintext bytes, that may be sent in chunks. Files are spooled to disk, so this caps disk use.
pub(crate) const MAX_TRANSFER_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// Largest `Text` or `PubkeyBroadcast` message, in plaintext bytes, that may be sent in chunks. The receiver reassembles
/// these in memory.
pub(crate) const MAX_IN_MEMORY: u64 = 16 * 1024 * 1024;

/// Largest chunked message of type `msg_type`, or `None` if that type cannot be chunked.
///
/// `Chunked` cannot nest, and an `Unknown` type has no handler, so buffering it would be wasted work.
fn max_size(msg_type: MessageType) -> Option<u64> {
    match msg_type {
        MessageType::File => Some(MAX_TRANSFER_SIZE),
        MessageType::Text | MessageType::PubkeyBroadcast => Some(MAX_IN_MEMORY),
        MessageType::Chunked | MessageType::Unknown(_) => None,
    }
}

/// Like [`max_size`], but a type that cannot be chunked is a protocol error. Shared by the sender and the receiver.
pub(crate) fn chunk_limit(msg_type: MessageType) -> Result<u64> {
    max_size(msg_type)
        .ok_or_else(|| ChatError::Protocol(format!("message type {msg_type:?} cannot be chunked")))
}

/// One piece of a message that was too large for a single frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedMessage<'a> {
    /// Random identifier shared by every chunk of one message.
    pub transfer_id: u64,
    /// The type the reassembled message has.
    pub msg_type: MessageType,
    /// Size of the reassembled plaintext payload in bytes.
    pub total_size: u64,
    /// Zero-based position of this chunk in the message.
    pub chunk: u32,
    pub data: &'a [u8],
}

impl<'a> ChunkedMessage<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + self.data.len());
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
        out.extend_from_slice(&self.msg_type.to_u16().to_be_bytes());
        out.extend_from_slice(&self.total_size.to_be_bytes());
        out.extend_from_slice(&self.chunk.to_be_bytes());
        out.extend_from_slice(self.data);
        out
    }

    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let short = || ChatError::Protocol(format!("chunk too short: {} bytes", bytes.len()));
        let (id, rest) = bytes.split_first_chunk::<8>().ok_or_else(short)?;
        let (msg_type, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        let (total_size, rest) = rest.split_first_chunk::<8>().ok_or_else(short)?;
        let (chunk, data) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        Ok(Self {
            transfer_id: u64::from_be_bytes(*id),
            msg_type: MessageType::from(u16::from_be_bytes(*msg_type)),
            total_size: u64::from_be_bytes(*total_size),
            chunk: u32::from_be_bytes(*chunk),
            data,
        })
    }
}

/// How a send ended when it did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// The whole payload was sent.
    Complete,
    /// The payload was sent, but the source held more than `total_size` bytes; the extra bytes were not sent.
    SourceGrew,
    /// The cancel flag was set before the payload was finished. Receivers were told to drop any partial transfer.
    Cancelled,
}

/// The sending side of a connection: the stream plus the key, username and cancel flag every outgoing frame needs.
pub struct Outbox<'a, W: Write> {
    stream: &'a mut W,
    key: &'a [u8; 32],
    username: &'a str,
    /// Checked before each chunk; once set, the send stops and receivers are told to drop it.
    cancel: &'a AtomicBool,
}

impl<'a, W: Write> Outbox<'a, W> {
    pub fn new(
        stream: &'a mut W,
        key: &'a [u8; 32],
        username: &'a str,
        cancel: &'a AtomicBool,
    ) -> Self {
        Self {
            stream,
            key,
            username,
            cancel,
        }
    }

    pub fn username(&self) -> &str {
        self.username
    }

    /// Encrypt and send an in-memory payload as a message of type `msg_type`.
    pub fn send_bytes(&mut self, msg_type: MessageType, payload: &[u8]) -> Result<SendOutcome> {
        self.send(msg_type, payload, payload.len() as u64)
    }

    /// Encrypt and send `total_size` bytes read from `reader` as a message of type `msg_type`.
    ///
    /// A payload that fits in one frame is sent as a plain frame of `msg_type`. Anything larger is streamed from `reader` as a
    /// series of `Chunked` frames, so at most one chunk is held in memory at a time.
    pub fn send(
        &mut self,
        msg_type: MessageType,
        mut reader: impl Read,
        total_size: u64,
    ) -> Result<SendOutcome> {
        if total_size <= MAX_SINGLE_PAYLOAD as u64 {
            let payload = read_exactly(&mut reader, total_size as usize)?;
            self.send_frame(msg_type, &payload)?;
            return outcome_for(&mut reader).map_err(Into::into);
        }
        self.send_chunked(msg_type, reader, total_size)
    }

    fn send_chunked(
        &mut self,
        msg_type: MessageType,
        mut reader: impl Read,
        total_size: u64,
    ) -> Result<SendOutcome> {
        let limit = chunk_limit(msg_type)?;
        if total_size > limit {
            return Err(ChatError::Protocol(format!(
                "message too large: {total_size} bytes (max {limit})"
            )));
        }
        let cancel = self.cancel;
        let mut sender = ChunkSender {
            outbox: self,
            msg_type,
            transfer_id: rand::rng().next_u64(),
            total_size,
            next_chunk: 0,
        };
        let chunk_len = MAX_CHUNK_DATA as u64;
        // Stops at the first chunk that is not a plain success: a cancel or an error.
        let stopped = (0..total_size.div_ceil(chunk_len))
            .map(|index| {
                if signal::shutdown_requested(cancel) {
                    return Ok(SendOutcome::Cancelled);
                }
                let len = chunk_len.min(total_size - index * chunk_len) as usize;
                sender
                    .send(&read_exactly(&mut reader, len)?)
                    .map(|()| SendOutcome::Complete)
            })
            .find(|step| !matches!(step, Ok(SendOutcome::Complete)));
        match stopped {
            None => outcome_for(&mut reader).map_err(Into::into),
            Some(step) => {
                sender.abort();
                step
            }
        }
    }

    fn send_frame(&mut self, msg_type: MessageType, payload: &[u8]) -> Result<()> {
        let encrypted = crypto::encrypt(self.key, self.username, payload)?;
        protocol::write_message(self.stream, msg_type, &encrypted)
    }
}

/// Sends the chunks of one transfer and remembers how many have gone out.
struct ChunkSender<'o, 'a, W: Write> {
    outbox: &'o mut Outbox<'a, W>,
    msg_type: MessageType,
    transfer_id: u64,
    total_size: u64,
    next_chunk: u32,
}

impl<W: Write> ChunkSender<'_, '_, W> {
    fn send(&mut self, data: &[u8]) -> Result<()> {
        let chunk = ChunkedMessage {
            transfer_id: self.transfer_id,
            msg_type: self.msg_type,
            total_size: self.total_size,
            chunk: self.next_chunk,
            data,
        };
        self.outbox
            .send_frame(MessageType::Chunked, &chunk.encode())?;
        self.next_chunk += 1;
        Ok(())
    }

    /// Tell receivers to drop the transfer by sending an empty chunk in the next index. Nothing is sent if chunk 0 has not
    /// gone out, because receivers do not know the transfer yet.
    fn abort(&mut self) {
        if self.next_chunk > 0 {
            let _ = self.send(&[]);
        }
    }
}

/// `SourceGrew` if `reader` still has data after the announced size was read.
fn outcome_for(reader: &mut impl Read) -> std::io::Result<SendOutcome> {
    let mut extra = [0u8; 1];
    Ok(match reader.read(&mut extra)? {
        0 => SendOutcome::Complete,
        _ => SendOutcome::SourceGrew,
    })
}

fn read_exactly(reader: &mut impl Read, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => {
            ChatError::Protocol("source ended before the expected size was read".into())
        }
        _ => e.into(),
    })?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::Ordering;

    const KEY: [u8; 32] = [7u8; 32];

    /// Read every frame from `wire` and decrypt it.
    fn frames(wire: Vec<u8>) -> Vec<(MessageType, Vec<u8>)> {
        let mut cursor = Cursor::new(wire);
        std::iter::from_fn(|| protocol::read_message(&mut cursor).unwrap())
            .map(|(t, data)| (t, crypto::decrypt(&KEY, &data).unwrap().1))
            .collect()
    }

    fn send(payload: &[u8]) -> Vec<(MessageType, Vec<u8>)> {
        let mut wire = Vec::new();
        Outbox::new(&mut wire, &KEY, "alice", &AtomicBool::new(false))
            .send_bytes(MessageType::File, payload)
            .unwrap();
        frames(wire)
    }

    #[test]
    fn encode_decode_round_trip() {
        let chunk = ChunkedMessage {
            transfer_id: 0x0102_0304_0506_0708,
            msg_type: MessageType::File,
            total_size: 5_000_000,
            chunk: 3,
            data: b"payload",
        };
        let encoded = chunk.encode();
        assert_eq!(encoded.len(), CHUNK_HEADER_LEN + 7);
        assert_eq!(ChunkedMessage::decode(&encoded).unwrap(), chunk);
    }

    #[test]
    fn decode_rejects_short_header() {
        assert!(ChunkedMessage::decode(&[0u8; CHUNK_HEADER_LEN - 1]).is_err());
    }

    #[test]
    fn small_payload_is_a_single_frame() {
        let sent = send(b"hello");
        assert_eq!(sent, vec![(MessageType::File, b"hello".to_vec())]);
    }

    #[test]
    fn payload_at_single_frame_limit_is_not_chunked() {
        let payload = vec![1u8; MAX_SINGLE_PAYLOAD];
        let sent = send(&payload);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, MessageType::File);
    }

    #[test]
    fn large_payload_is_chunked_in_order() {
        let payload: Vec<u8> = (0..MAX_CHUNK_DATA * 2 + 10).map(|i| i as u8).collect();
        let sent = send(&payload);
        assert_eq!(sent.len(), 3);

        let chunks: Vec<ChunkedMessage> = sent
            .iter()
            .map(|(t, data)| {
                assert_eq!(*t, MessageType::Chunked);
                ChunkedMessage::decode(data).unwrap()
            })
            .collect();
        assert!(
            chunks
                .iter()
                .all(|c| c.transfer_id == chunks[0].transfer_id)
        );
        assert!(
            chunks
                .iter()
                .all(|c| c.msg_type == MessageType::File && c.total_size == payload.len() as u64)
        );
        assert!(chunks.iter().enumerate().all(|(i, c)| c.chunk == i as u32));
        let joined: Vec<u8> = chunks.iter().flat_map(|c| c.data.iter().copied()).collect();
        assert_eq!(joined, payload);
    }

    #[test]
    fn every_chunk_frame_fits_the_frame_limit() {
        let payload = vec![0u8; MAX_SINGLE_PAYLOAD + 1];
        let mut wire = Vec::new();
        let long_name = "u".repeat(255);
        Outbox::new(&mut wire, &KEY, &long_name, &AtomicBool::new(false))
            .send_bytes(MessageType::File, &payload)
            .unwrap();
        let mut cursor = Cursor::new(wire);
        let count = std::iter::from_fn(|| protocol::read_message(&mut cursor).unwrap()).count();
        assert_eq!(count, 2);
    }

    #[test]
    fn short_reader_is_an_error() {
        let payload = vec![0u8; MAX_CHUNK_DATA];
        let mut wire = Vec::new();
        let claimed = (MAX_CHUNK_DATA * 2) as u64;
        assert!(
            Outbox::new(&mut wire, &KEY, "alice", &AtomicBool::new(false))
                .send(MessageType::File, payload.as_slice(), claimed)
                .is_err()
        );
    }

    #[test]
    fn oversized_transfer_is_rejected_before_sending() {
        let mut wire = Vec::new();
        let result = Outbox::new(&mut wire, &KEY, "alice", &AtomicBool::new(false)).send(
            MessageType::File,
            std::io::empty(),
            MAX_TRANSFER_SIZE + 1,
        );
        assert!(result.is_err());
        assert!(wire.is_empty());
    }

    /// A reader that raises `flag` once `limit` bytes have been read, to cancel a send midway.
    struct CancelAfter<'a> {
        data: Cursor<Vec<u8>>,
        limit: u64,
        flag: &'a AtomicBool,
    }

    impl Read for CancelAfter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.data.read(buf)?;
            if self.data.position() >= self.limit {
                self.flag.store(true, Ordering::Relaxed);
            }
            Ok(n)
        }
    }

    fn send_cancelling_after(
        limit: u64,
        payload_len: usize,
    ) -> (SendOutcome, Vec<(MessageType, Vec<u8>)>) {
        let cancel = AtomicBool::new(false);
        let reader = CancelAfter {
            data: Cursor::new(vec![9u8; payload_len]),
            limit,
            flag: &cancel,
        };
        let mut wire = Vec::new();
        let outcome = Outbox::new(&mut wire, &KEY, "alice", &cancel)
            .send(MessageType::File, reader, payload_len as u64)
            .unwrap();
        (outcome, frames(wire))
    }

    #[test]
    fn cancel_after_first_chunk_stops_and_sends_abort() {
        let (outcome, sent) = send_cancelling_after(MAX_CHUNK_DATA as u64, MAX_CHUNK_DATA * 3);
        assert_eq!(outcome, SendOutcome::Cancelled);
        let chunks: Vec<_> = sent
            .iter()
            .map(|(_, d)| ChunkedMessage::decode(d).unwrap())
            .collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].data.len(), MAX_CHUNK_DATA);
        assert!(chunks[1].data.is_empty());
        assert_eq!(chunks[1].chunk, 1);
        assert_eq!(chunks[1].transfer_id, chunks[0].transfer_id);
    }

    #[test]
    fn cancel_before_first_chunk_sends_nothing() {
        let payload = vec![0u8; MAX_CHUNK_DATA * 2];
        let mut wire = Vec::new();
        let outcome = Outbox::new(&mut wire, &KEY, "alice", &AtomicBool::new(true))
            .send_bytes(MessageType::File, &payload);
        assert_eq!(outcome.unwrap(), SendOutcome::Cancelled);
        assert!(wire.is_empty());
    }

    #[test]
    fn failure_after_first_chunk_sends_abort() {
        let payload = vec![0u8; MAX_CHUNK_DATA + 10];
        let mut wire = Vec::new();
        let claimed = (MAX_CHUNK_DATA * 2) as u64;
        let result = Outbox::new(&mut wire, &KEY, "alice", &AtomicBool::new(false)).send(
            MessageType::File,
            payload.as_slice(),
            claimed,
        );
        assert!(result.is_err());
        let sent = frames(wire);
        let last = ChunkedMessage::decode(&sent.last().unwrap().1)
            .unwrap()
            .data
            .len();
        assert_eq!((sent.len(), last), (2, 0));
    }

    #[test]
    fn source_that_grew_is_reported() {
        let payload = vec![1u8; MAX_CHUNK_DATA + 10];
        let mut wire = Vec::new();
        let announced = (MAX_CHUNK_DATA + 5) as u64;
        let outcome = Outbox::new(&mut wire, &KEY, "a", &AtomicBool::new(false)).send(
            MessageType::File,
            payload.as_slice(),
            announced,
        );
        assert_eq!(outcome.unwrap(), SendOutcome::SourceGrew);
        let mut small_wire = Vec::new();
        let small = Outbox::new(&mut small_wire, &KEY, "a", &AtomicBool::new(false)).send(
            MessageType::File,
            &b"abc"[..],
            2,
        );
        assert_eq!(small.unwrap(), SendOutcome::SourceGrew);
    }

    fn send_err(msg_type: MessageType, size: u64) -> (String, Vec<u8>) {
        let mut wire = Vec::new();
        let err = Outbox::new(&mut wire, &KEY, "alice", &AtomicBool::new(false))
            .send(msg_type, std::io::empty(), size)
            .unwrap_err();
        (err.to_string(), wire)
    }

    #[test]
    fn oversized_text_is_rejected_before_sending() {
        let (err, wire) = send_err(MessageType::Text, 17 * 1024 * 1024);
        assert!(err.contains("too large"), "{err}");
        assert!(wire.is_empty());
    }

    #[test]
    fn unchunkable_types_are_rejected_before_sending() {
        [MessageType::Chunked, MessageType::Unknown(0x99)]
            .into_iter()
            .for_each(|t| {
                let (err, wire) = send_err(t, MAX_SINGLE_PAYLOAD as u64 + 1);
                assert!(err.contains("cannot be chunked"), "{err}");
                assert!(wire.is_empty());
            });
    }
}
