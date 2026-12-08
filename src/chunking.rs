//! Splitting messages that are too large for one frame into encrypted `Chunked` frames.
//!
//! Each chunk is encrypted on its own, so the receiver can authenticate and store every chunk as it arrives instead of
//! buffering the whole message. The chunk header travels inside the encrypted plaintext and is authenticated with it.
//!
//! Chunk plaintext (before encryption):
//! `[u64 BE transfer_id][u16 BE inner msg_type][u64 BE total_size][u32 BE chunk_index][data...]`

use std::io::{Read, Write};

use rand::RngCore;

use crate::crypto;
use crate::error::{ChatError, Result};
use crate::protocol::{self, MAX_MESSAGE_SIZE, MessageType};

/// Size of the header that precedes the data in every chunk.
pub const CHUNK_HEADER_LEN: usize = 8 + 2 + 8 + 4;

/// Largest plaintext payload that still fits in a single frame after encryption.
pub const MAX_SINGLE_PAYLOAD: usize = MAX_MESSAGE_SIZE as usize - crypto::MAX_ENCRYPTION_OVERHEAD;

/// Largest amount of message data carried by one chunk.
pub const MAX_CHUNK_DATA: usize = MAX_SINGLE_PAYLOAD - CHUNK_HEADER_LEN;

/// Largest message, in plaintext bytes, that may be sent in chunks. File transfers are spooled to disk, so this caps disk use.
pub const MAX_TRANSFER_SIZE: u64 = 4 * 1024 * 1024 * 1024;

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
        if bytes.len() < CHUNK_HEADER_LEN {
            return Err(ChatError::Protocol(format!(
                "chunk too short: {} bytes",
                bytes.len()
            )));
        }
        let (header, data) = bytes.split_at(CHUNK_HEADER_LEN);
        let (id, rest) = header.split_at(8);
        let (msg_type, rest) = rest.split_at(2);
        let (total_size, chunk) = rest.split_at(8);
        Ok(Self {
            transfer_id: u64::from_be_bytes(id.try_into().expect("8-byte slice")),
            msg_type: MessageType::from(u16::from_be_bytes(
                msg_type.try_into().expect("2-byte slice"),
            )),
            total_size: u64::from_be_bytes(total_size.try_into().expect("8-byte slice")),
            chunk: u32::from_be_bytes(chunk.try_into().expect("4-byte slice")),
            data,
        })
    }
}

/// Encrypt and send `total_size` bytes read from `reader` as a message of type `msg_type`.
///
/// A payload that fits in one frame is sent as a plain frame of `msg_type`. Anything larger is streamed from `reader` as a
/// series of `Chunked` frames, so at most one chunk is held in memory at a time.
pub fn send_payload(
    stream: &mut impl Write,
    key: &[u8; 32],
    username: &str,
    msg_type: MessageType,
    mut reader: impl Read,
    total_size: u64,
) -> Result<()> {
    if total_size <= MAX_SINGLE_PAYLOAD as u64 {
        let payload = read_exactly(&mut reader, total_size as usize)?;
        return send_frame(stream, key, username, msg_type, &payload);
    }
    send_chunked(stream, key, username, msg_type, reader, total_size)
}

fn send_chunked(
    stream: &mut impl Write,
    key: &[u8; 32],
    username: &str,
    msg_type: MessageType,
    mut reader: impl Read,
    total_size: u64,
) -> Result<()> {
    if total_size > MAX_TRANSFER_SIZE {
        return Err(ChatError::Protocol(format!(
            "message too large: {total_size} bytes (max {MAX_TRANSFER_SIZE})"
        )));
    }
    let transfer_id = rand::rng().next_u64();
    let chunk_len = MAX_CHUNK_DATA as u64;
    (0..total_size.div_ceil(chunk_len)).try_for_each(|index| {
        let len = chunk_len.min(total_size - index * chunk_len) as usize;
        let data = read_exactly(&mut reader, len)?;
        let chunk = ChunkedMessage {
            transfer_id,
            msg_type,
            total_size,
            // Bounded by MAX_TRANSFER_SIZE / MAX_CHUNK_DATA, far below u32::MAX.
            chunk: index as u32,
            data: &data,
        };
        send_frame(stream, key, username, MessageType::Chunked, &chunk.encode())
    })
}

fn send_frame(
    stream: &mut impl Write,
    key: &[u8; 32],
    username: &str,
    msg_type: MessageType,
    payload: &[u8],
) -> Result<()> {
    let encrypted = crypto::encrypt(key, username, payload)?;
    protocol::write_message(stream, msg_type, &encrypted)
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
        send_payload(
            &mut wire,
            &KEY,
            "alice",
            MessageType::File,
            payload,
            payload.len() as u64,
        )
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
        send_payload(
            &mut wire,
            &KEY,
            &long_name,
            MessageType::File,
            payload.as_slice(),
            payload.len() as u64,
        )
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
            send_payload(
                &mut wire,
                &KEY,
                "alice",
                MessageType::File,
                payload.as_slice(),
                claimed
            )
            .is_err()
        );
    }

    #[test]
    fn oversized_transfer_is_rejected_before_sending() {
        let mut wire = Vec::new();
        let result = send_payload(
            &mut wire,
            &KEY,
            "alice",
            MessageType::File,
            std::io::empty(),
            MAX_TRANSFER_SIZE + 1,
        );
        assert!(result.is_err());
        assert!(wire.is_empty());
    }
}
