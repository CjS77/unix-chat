//! Receiving side of chunked messages, plus the file-saving helpers shared with single-frame file transfers.
//!
//! A chunked `File` message is spooled to a hidden `.part` file in the shared directory as its chunks arrive, then renamed
//! into place once complete; memory use stays at one chunk. Text and public-key messages are rebuilt in memory under a smaller cap;
//! other inner types (`Chunked`, unknown) are refused.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tempfile::NamedTempFile;

use crate::chunking::{self, ChunkedMessage};
use crate::error::{ChatError, IoResultExt, Result};
use crate::protocol::MessageType;

/// Most transfers in progress at once; the oldest is dropped to make room for a new one.
const MAX_PENDING: usize = 8;

/// Partial files modified more recently than this are never swept. A spool file is locked a moment after it is created,
/// and this keeps a sweep from deleting one in that gap.
const SWEEP_GRACE: Duration = Duration::from_secs(60);

/// What a received chunk led to.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The chunk was stored (or belonged to a transfer this receiver is not following); nothing to report.
    Pending,
    /// The first chunk of a file arrived.
    FileStarted { name: String, total: u64 },
    /// A file arrived in full and was saved at `path`.
    FileReceived { name: String, path: PathBuf },
    /// The sender abandoned a transfer this receiver was following; its partial data is gone.
    Cancelled,
    /// A non-file message arrived in full.
    MessageReceived {
        msg_type: MessageType,
        payload: Vec<u8>,
    },
}

/// Longest basename most filesystems accept (NAME_MAX). Rejecting longer names up front makes a
/// chunked transfer fail at its first chunk rather than after the whole file has arrived.
const MAX_FILENAME_BYTES: usize = 255;

/// Build the `[u16 BE name_len][name]` header of a file payload; the inverse of `parse_file_header`.
/// Fails if the name exceeds `MAX_FILENAME_BYTES`, which the receiver would reject anyway.
pub(crate) fn encode_file_header(name: &str) -> Result<Vec<u8>> {
    if name.len() > MAX_FILENAME_BYTES {
        return Err(ChatError::Protocol("filename too long".into()));
    }
    // Cannot truncate: MAX_FILENAME_BYTES fits in a u16.
    let len = name.len() as u16;
    Ok([&len.to_be_bytes()[..], name.as_bytes()].concat())
}

/// Parse the `[u16 BE name_len][name]` header of a file payload.
/// Returns the sanitised basename and the header length, i.e. the offset at which the file content starts.
pub(crate) fn parse_file_header(payload: &[u8]) -> Result<(String, usize)> {
    let malformed = |why: &str| ChatError::Protocol(format!("malformed file message: {why}"));
    let len_bytes = payload.get(..2).ok_or_else(|| malformed("too short"))?;
    let header_len = 2 + u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let name_bytes = payload
        .get(2..header_len)
        .ok_or_else(|| malformed("filename truncated"))?;
    let name =
        std::str::from_utf8(name_bytes).map_err(|_| malformed("invalid filename encoding"))?;
    // Only the basename is used, which rules out path traversal.
    match Path::new(name).file_name().and_then(|n| n.to_str()) {
        Some(n) if n.len() > MAX_FILENAME_BYTES => Err(malformed("filename too long")),
        Some(n) if !n.is_empty() && n != ".." && n != "." => Ok((n.to_string(), header_len)),
        _ => Err(malformed("invalid filename")),
    }
}

/// Save `content` as a new file named after `name` in `dir`, never overwriting an existing file.
fn save_file(dir: &Path, name: &str, content: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).io_path_context(dir, "creating directory")?;
    let (mut file, dest) = create_unique_file(dir, name)?;
    file.write_all(content).io_path_context(&dest, "writing")?;
    Ok(dest)
}

/// Candidate file names for `name`, in the order they are tried: `name`, then `stem-1.ext`, `stem-2.ext`, etc.
fn candidate_names(name: &str) -> impl Iterator<Item = String> + '_ {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let ext = Path::new(name).extension().and_then(|s| s.to_str());
    std::iter::once(name.to_string()).chain((1..1000u32).map(move |n| match ext {
        Some(e) => format!("{stem}-{n}.{e}"),
        None => format!("{stem}-{n}"),
    }))
}

/// The error for when every name from `candidate_names` already exists in `dir`.
fn all_names_taken(dir: &Path, name: &str) -> ChatError {
    ChatError::Io {
        source: ErrorKind::AlreadyExists.into(),
        context: format!(
            "all candidate names for '{name}' in '{}' are taken",
            dir.display()
        ),
    }
}

/// Create a new file that does not overwrite any existing file, trying the names from `candidate_names`.
/// Uses `create_new` (O_EXCL) so the creation is race-free.
fn create_unique_file(dir: &Path, name: &str) -> Result<(File, PathBuf)> {
    // Only a name collision moves on to the next candidate; any other failure would repeat for every name.
    candidate_names(name)
        .map(|candidate| dir.join(candidate))
        .find_map(|path| match File::create_new(&path) {
            Ok(file) => Some(Ok((file, path))),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => None,
            Err(e) => Some(Err(e).io_path_context(&path, "creating")),
        })
        .unwrap_or_else(|| Err(all_names_taken(dir, name)))
}

/// Rebuilds chunked messages from the chunks of every sender in a topic.
pub struct Reassembler {
    /// Where files are spooled and saved. `None` when there is nowhere to save files.
    spool_dir: Option<PathBuf>,
    pending: HashMap<(String, u64), Transfer>,
    /// Counter giving each transfer its age, so the oldest can be dropped.
    started: u64,
}

impl Reassembler {
    /// Create a reassembler, first deleting partial files left in `spool_dir` by receivers that died mid-transfer.
    pub fn new(spool_dir: Option<PathBuf>) -> Self {
        if let Some(dir) = &spool_dir {
            sweep_stale_parts(dir);
        }
        Self {
            spool_dir,
            pending: HashMap::new(),
            started: 0,
        }
    }

    /// The directory files are saved in, or the one error reported when there is none.
    fn shared_dir(&self) -> Result<&Path> {
        self.spool_dir
            .as_deref()
            .ok_or_else(|| ChatError::Protocol("HOME not set, cannot save file".into()))
    }

    /// Save a single-frame file's `content` under `name` in the shared directory.
    pub fn save_file(&self, name: &str, content: &[u8]) -> Result<PathBuf> {
        save_file(self.shared_dir()?, name, content)
    }

    /// Take one decrypted chunk from `sender`.
    ///
    /// A chunk for a transfer this receiver does not know about (because it joined after the first chunk, or the transfer
    /// already failed) is ignored. Any error abandons the transfer and deletes its partial file.
    pub fn accept(&mut self, sender: &str, chunk: &ChunkedMessage) -> Result<Event> {
        let key = (sender.to_string(), chunk.transfer_id);
        let result = match chunk.chunk {
            0 => self.start(&key, chunk),
            _ if chunk.data.is_empty() => Ok(self.cancel(&key)),
            _ if self.pending.contains_key(&key) => self.resume(&key, chunk),
            _ => Ok(Event::Pending),
        };
        if result.is_err() {
            self.pending.remove(&key);
        }
        result
    }

    /// An empty chunk after chunk 0 is the sender's signal that it gave up on the transfer. Dropping the transfer deletes
    /// its partial file. An abort for a transfer this receiver is not following is ignored.
    fn cancel(&mut self, key: &(String, u64)) -> Event {
        match self.pending.remove(key) {
            Some(_) => Event::Cancelled,
            None => Event::Pending,
        }
    }

    /// Drop any transfer `sender` has in progress. A sender sends one message at a time, so once it sends anything else
    /// its unfinished transfer is dead.
    pub fn forget_sender(&mut self, sender: &str) {
        self.pending.retain(|(s, _), _| s != sender);
    }

    fn start(&mut self, key: &(String, u64), chunk: &ChunkedMessage) -> Result<Event> {
        self.forget_sender(&key.0);
        self.evict_oldest_if_full();
        let sink = Sink::open(self.shared_dir(), chunk)?;
        let started = match &sink {
            Sink::Spool(spool) => Event::FileStarted {
                name: spool.name.clone(),
                total: chunk.total_size,
            },
            Sink::Memory(_) => Event::Pending,
        };
        self.started += 1;
        let transfer = Transfer {
            sink,
            msg_type: chunk.msg_type,
            total: chunk.total_size,
            received: 0,
            next_chunk: 0,
            age: self.started,
        };
        self.pending.insert(key.clone(), transfer);
        match self.resume(key, chunk)? {
            Event::Pending => Ok(started),
            done => Ok(done),
        }
    }

    fn resume(&mut self, key: &(String, u64), chunk: &ChunkedMessage) -> Result<Event> {
        let transfer = self
            .pending
            .get_mut(key)
            .expect("caller checked the transfer is pending");
        transfer.append(chunk)?;
        if transfer.received < transfer.total {
            return Ok(Event::Pending);
        }
        let transfer = self.pending.remove(key).expect("transfer is pending");
        transfer.finish()
    }

    fn evict_oldest_if_full(&mut self) {
        if self.pending.len() < MAX_PENDING {
            return;
        }
        let oldest = self
            .pending
            .iter()
            .min_by_key(|(_, t)| t.age)
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            self.pending.remove(&key);
        }
    }
}

/// Every spool file name is `SPOOL_PREFIX`, `SPOOL_RAND_LEN` random alphanumeric characters, then `SPOOL_SUFFIX`.
const SPOOL_PREFIX: &str = ".uc-";
const SPOOL_SUFFIX: &str = ".part";
const SPOOL_RAND_LEN: usize = 12;

/// Whether `name` is a spool file name, as created by `Spool::create`.
fn is_part_file_name(name: &str) -> bool {
    name.strip_prefix(SPOOL_PREFIX)
        .and_then(|rest| rest.strip_suffix(SPOOL_SUFFIX))
        .is_some_and(|id| {
            id.len() == SPOOL_RAND_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// Delete abandoned partial files in `dir`. A live spool holds an exclusive `flock` on its file, so a file that cannot be
/// locked belongs to a running receiver (possibly another client on the same topic) and is left alone. Failures are
/// ignored: the sweep only reclaims space.
fn sweep_stale_parts(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(is_part_file_name))
        .map(|e| e.path())
        .for_each(|path| remove_if_abandoned(&path));
}

fn remove_if_abandoned(path: &Path) {
    let Ok(file) = File::open(path) else {
        return;
    };
    let recently_modified = file
        .metadata()
        .and_then(|m| m.modified())
        .is_ok_and(|t| !t.elapsed().is_ok_and(|age| age >= SWEEP_GRACE));
    if !recently_modified && file.try_lock().is_ok() {
        let _ = std::fs::remove_file(path);
    }
}

struct Transfer {
    sink: Sink,
    msg_type: MessageType,
    total: u64,
    /// Payload bytes received so far, including a file's name header.
    received: u64,
    next_chunk: u32,
    age: u64,
}

impl Transfer {
    fn append(&mut self, chunk: &ChunkedMessage) -> Result<()> {
        let bad = |why: String| Err(ChatError::Protocol(why));
        if chunk.chunk != self.next_chunk {
            return bad(format!(
                "expected chunk {}, got {}",
                self.next_chunk, chunk.chunk
            ));
        }
        if chunk.total_size != self.total || chunk.msg_type != self.msg_type {
            return bad("chunk does not match the transfer it belongs to".into());
        }
        if chunk.data.is_empty() {
            return bad("empty chunk".into());
        }
        let received = self.received + chunk.data.len() as u64;
        if received > self.total {
            return bad(format!(
                "received {received} bytes, more than the announced {}",
                self.total
            ));
        }
        self.sink.write(chunk)?;
        self.received = received;
        self.next_chunk += 1;
        Ok(())
    }

    fn finish(self) -> Result<Event> {
        match self.sink {
            Sink::Spool(spool) => spool.finish(),
            Sink::Memory(payload) => Ok(Event::MessageReceived {
                msg_type: self.msg_type,
                payload,
            }),
        }
    }
}

enum Sink {
    Spool(Spool),
    Memory(Vec<u8>),
}

impl Sink {
    fn open(spool_dir: Result<&Path>, chunk: &ChunkedMessage) -> Result<Self> {
        let limit = chunking::chunk_limit(chunk.msg_type)?;
        if chunk.total_size > limit {
            return Err(ChatError::Protocol(format!(
                "{:?} too large: {} bytes (max {limit})",
                chunk.msg_type, chunk.total_size
            )));
        }
        match chunk.msg_type {
            MessageType::File => Spool::create(spool_dir?, chunk).map(Sink::Spool),
            _ => Ok(Sink::Memory(Vec::new())),
        }
    }

    fn write(&mut self, chunk: &ChunkedMessage) -> Result<()> {
        match self {
            Sink::Spool(spool) => spool.write(chunk),
            Sink::Memory(buf) => {
                buf.extend_from_slice(chunk.data);
                Ok(())
            }
        }
    }
}

/// A file being received, written to a hidden `.part` temp file next to where it will end up. The temp file deletes itself
/// when dropped. Its open handle holds an exclusive `flock` for as long as the spool lives, which marks it as in use to
/// other receivers' sweeps.
struct Spool {
    file: NamedTempFile,
    dir: PathBuf,
    name: String,
    /// Length of the name header at the start of chunk 0, which is not part of the file content.
    header_len: usize,
}

impl Spool {
    fn create(dir: &Path, chunk: &ChunkedMessage) -> Result<Self> {
        let (name, header_len) = parse_file_header(chunk.data)?;
        std::fs::create_dir_all(dir).io_path_context(dir, "creating directory")?;
        let file = tempfile::Builder::new()
            .prefix(SPOOL_PREFIX)
            .suffix(SPOOL_SUFFIX)
            .rand_bytes(SPOOL_RAND_LEN)
            .tempfile_in(dir)
            .io_path_context(dir, "creating spool file in")?;
        // On failure `file` is dropped, which deletes it.
        file.as_file()
            .try_lock()
            .map_err(std::io::Error::from)
            .io_path_context(file.path(), "locking")?;
        Ok(Self {
            file,
            dir: dir.to_path_buf(),
            name,
            header_len,
        })
    }

    fn write(&mut self, chunk: &ChunkedMessage) -> Result<()> {
        let content = match chunk.chunk {
            0 => &chunk.data[self.header_len..],
            _ => chunk.data,
        };
        (&self.file)
            .write_all(content)
            .io_path_context(self.file.path(), "writing")
    }

    /// Move the finished file to a free name in the spool directory. `persist_noclobber` renames the file into place
    /// atomically without overwriting, so a taken name just moves on to the next candidate. On failure the temp file is
    /// dropped and deleted.
    fn finish(self) -> Result<Event> {
        let Self {
            dir, name, file, ..
        } = self;
        let placed = candidate_names(&name)
            .map(|c| dir.join(c))
            .try_fold(file, |file, dest| match file.persist_noclobber(&dest) {
                Ok(_) => ControlFlow::Break(Ok(dest)),
                Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                    ControlFlow::Continue(e.file)
                }
                Err(e) => {
                    ControlFlow::Break(Err(e.error).io_path_context(&dest, "moving into place"))
                }
            });
        match placed {
            ControlFlow::Break(result) => result.map(|path| Event::FileReceived { name, path }),
            ControlFlow::Continue(_) => Err(all_names_taken(&dir, &name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_unique_file_returns_non_collision_error_after_one_attempt() {
        // The first candidate fails with NotFound; `f-1.txt` would succeed, so a retry loop would not error.
        let dir = tempfile::tempdir().unwrap();
        let err = create_unique_file(dir.path(), "missing-subdir/f.txt").unwrap_err();
        let attempted = dir.path().join("missing-subdir/f.txt");
        assert!(
            matches!(&err, ChatError::Io { source, context }
                if source.kind() == ErrorKind::NotFound && context.contains(attempted.to_str().unwrap())),
            "{err:?}"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn create_unique_file_skips_existing_names() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), b"x").unwrap();
        let (_, path) = create_unique_file(dir.path(), "f.txt").unwrap();
        assert_eq!(path.file_name().unwrap(), "f-1.txt");
        assert_eq!(std::fs::read(dir.path().join("f.txt")).unwrap(), b"x");
    }

    fn file_payload(name: &str, content: &[u8]) -> Vec<u8> {
        let mut payload = encode_file_header(name).unwrap();
        payload.extend_from_slice(content);
        payload
    }

    /// Split `payload` into chunks of `size` bytes.
    fn chunks(
        id: u64,
        msg_type: MessageType,
        payload: &[u8],
        size: usize,
    ) -> Vec<ChunkedMessage<'_>> {
        payload
            .chunks(size)
            .enumerate()
            .map(|(i, data)| ChunkedMessage {
                transfer_id: id,
                msg_type,
                total_size: payload.len() as u64,
                chunk: i as u32,
                data,
            })
            .collect()
    }

    fn part_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "part"))
            .collect()
    }

    fn setup() -> (tempfile::TempDir, Reassembler) {
        let dir = tempfile::tempdir().unwrap();
        let reassembler = Reassembler::new(Some(dir.path().to_path_buf()));
        (dir, reassembler)
    }

    fn feed(r: &mut Reassembler, sender: &str, chunks: &[ChunkedMessage]) -> Vec<Event> {
        chunks
            .iter()
            .map(|c| r.accept(sender, c).unwrap())
            .collect()
    }

    #[test]
    fn file_reassembles_byte_for_byte() {
        let (dir, mut r) = setup();
        let content: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
        let payload = file_payload("data.bin", &content);
        let events = feed(
            &mut r,
            "alice",
            &chunks(1, MessageType::File, &payload, 999),
        );

        assert_eq!(
            events[0],
            Event::FileStarted {
                name: "data.bin".into(),
                total: payload.len() as u64
            }
        );
        assert!(
            events[1..events.len() - 1]
                .iter()
                .all(|e| *e == Event::Pending)
        );
        let expected = dir.path().join("data.bin");
        assert_eq!(
            events.last().unwrap(),
            &Event::FileReceived {
                name: "data.bin".into(),
                path: expected.clone()
            }
        );
        assert_eq!(std::fs::read(expected).unwrap(), content);
        assert!(part_files(dir.path()).is_empty());
    }

    #[test]
    fn interleaved_transfers_both_complete() {
        let (dir, mut r) = setup();
        let a = file_payload("a.txt", &[b'a'; 5000]);
        let b = file_payload("b.txt", &[b'b'; 7000]);
        let (a_chunks, b_chunks) = (
            chunks(1, MessageType::File, &a, 1000),
            chunks(2, MessageType::File, &b, 1000),
        );
        let interleaved = (0..b_chunks.len()).flat_map(|i| {
            a_chunks
                .get(i)
                .map(|c| ("alice", c))
                .into_iter()
                .chain(std::iter::once(("bob", &b_chunks[i])))
        });
        let received = interleaved
            .map(|(sender, c)| r.accept(sender, c).unwrap())
            .filter(|e| matches!(e, Event::FileReceived { .. }))
            .count();

        assert_eq!(received, 2);
        assert_eq!(
            std::fs::read(dir.path().join("a.txt")).unwrap(),
            vec![b'a'; 5000]
        );
        assert_eq!(
            std::fs::read(dir.path().join("b.txt")).unwrap(),
            vec![b'b'; 7000]
        );
    }

    #[test]
    fn existing_file_is_not_overwritten() {
        let (dir, mut r) = setup();
        std::fs::write(dir.path().join("x.txt"), b"old").unwrap();
        let payload = file_payload("x.txt", b"new content");
        let events = feed(&mut r, "alice", &chunks(1, MessageType::File, &payload, 8));
        assert_eq!(
            events.last().unwrap(),
            &Event::FileReceived {
                name: "x.txt".into(),
                path: dir.path().join("x-1.txt")
            }
        );
        assert_eq!(std::fs::read(dir.path().join("x.txt")).unwrap(), b"old");
    }

    fn assert_rejected_and_cleaned(bad: ChunkedMessage) {
        let (dir, mut r) = setup();
        let payload = file_payload("f.bin", &[0u8; 3000]);
        let good = chunks(9, MessageType::File, &payload, 1000);
        r.accept("alice", &good[0]).unwrap();
        assert_eq!(part_files(dir.path()).len(), 1);

        assert!(r.accept("alice", &bad).is_err());
        assert!(part_files(dir.path()).is_empty());
        // The transfer is gone, so its remaining chunks are ignored.
        assert_eq!(r.accept("alice", &good[1]).unwrap(), Event::Pending);
    }

    #[test]
    fn out_of_order_chunk_is_rejected() {
        let data = [0u8; 1000];
        assert_rejected_and_cleaned(ChunkedMessage {
            transfer_id: 9,
            msg_type: MessageType::File,
            total_size: 3007,
            chunk: 2,
            data: &data,
        });
    }

    #[test]
    fn total_size_mismatch_is_rejected() {
        let data = [0u8; 1000];
        assert_rejected_and_cleaned(ChunkedMessage {
            transfer_id: 9,
            msg_type: MessageType::File,
            total_size: 9999,
            chunk: 1,
            data: &data,
        });
    }

    #[test]
    fn data_past_total_size_is_rejected() {
        let data = [0u8; 2500];
        assert_rejected_and_cleaned(ChunkedMessage {
            transfer_id: 9,
            msg_type: MessageType::File,
            total_size: 3007,
            chunk: 1,
            data: &data,
        });
    }

    #[test]
    fn oversized_transfer_is_rejected() {
        let (dir, mut r) = setup();
        let payload = file_payload("huge.bin", b"x");
        let chunk = ChunkedMessage {
            transfer_id: 1,
            msg_type: MessageType::File,
            total_size: chunking::MAX_TRANSFER_SIZE + 1,
            chunk: 0,
            data: &payload,
        };
        assert!(r.accept("alice", &chunk).is_err());
        assert!(part_files(dir.path()).is_empty());
    }

    #[test]
    fn new_transfer_from_same_sender_replaces_old() {
        let (dir, mut r) = setup();
        let first = file_payload("first.bin", &[1u8; 3000]);
        let second = file_payload("second.bin", &[2u8; 500]);
        r.accept("alice", &chunks(1, MessageType::File, &first, 1000)[0])
            .unwrap();
        feed(
            &mut r,
            "alice",
            &chunks(2, MessageType::File, &second, 1000),
        );

        assert!(part_files(dir.path()).is_empty());
        assert!(dir.path().join("second.bin").exists());
        assert!(!dir.path().join("first.bin").exists());
    }

    #[test]
    fn forget_sender_deletes_partial_file() {
        let (dir, mut r) = setup();
        let payload = file_payload("f.bin", &[0u8; 3000]);
        r.accept("alice", &chunks(1, MessageType::File, &payload, 1000)[0])
            .unwrap();
        r.forget_sender("alice");
        assert!(part_files(dir.path()).is_empty());
    }

    #[test]
    fn dropping_reassembler_deletes_partial_files() {
        let (dir, mut r) = setup();
        let payload = file_payload("f.bin", &[0u8; 3000]);
        r.accept("alice", &chunks(1, MessageType::File, &payload, 1000)[0])
            .unwrap();
        drop(r);
        assert!(part_files(dir.path()).is_empty());
    }

    #[test]
    fn oldest_transfer_is_evicted_when_full() {
        let (dir, mut r) = setup();
        let payload = file_payload("f.bin", &[0u8; 3000]);
        let mut evicted = PathBuf::new();
        (0..=MAX_PENDING as u64).for_each(|id| {
            let first = chunks(id, MessageType::File, &payload, 1000).remove(0);
            r.accept(&format!("user{id}"), &first).unwrap();
            if id == 0 {
                evicted = part_files(dir.path()).pop().unwrap();
            }
        });
        assert_eq!(part_files(dir.path()).len(), MAX_PENDING);
        assert!(!evicted.exists());
    }

    #[test]
    fn non_file_message_reassembles_in_memory() {
        let (dir, mut r) = setup();
        let text = vec![b't'; 2500];
        let events = feed(&mut r, "alice", &chunks(1, MessageType::Text, &text, 1000));
        assert_eq!(events[..2], [Event::Pending, Event::Pending]);
        assert_eq!(
            events[2],
            Event::MessageReceived {
                msg_type: MessageType::Text,
                payload: text
            }
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn non_file_message_over_memory_cap_is_rejected() {
        let (_dir, mut r) = setup();
        let chunk = ChunkedMessage {
            transfer_id: 1,
            msg_type: MessageType::Text,
            total_size: chunking::MAX_IN_MEMORY + 1,
            chunk: 0,
            data: b"t",
        };
        assert!(r.accept("alice", &chunk).is_err());
    }

    #[test]
    fn unchunkable_inner_types_are_rejected() {
        [MessageType::Unknown(0x99), MessageType::Chunked]
            .into_iter()
            .for_each(|msg_type| {
                let (_dir, mut r) = setup();
                let chunk = ChunkedMessage {
                    transfer_id: 1,
                    msg_type,
                    total_size: 10,
                    chunk: 0,
                    data: b"t",
                };
                assert!(
                    r.accept("alice", &chunk)
                        .unwrap_err()
                        .to_string()
                        .contains("cannot be chunked")
                );
            });
    }

    #[test]
    fn chunk_for_unknown_transfer_is_ignored() {
        let (_dir, mut r) = setup();
        let chunk = ChunkedMessage {
            transfer_id: 1,
            msg_type: MessageType::File,
            total_size: 10,
            chunk: 3,
            data: b"x",
        };
        assert_eq!(r.accept("alice", &chunk).unwrap(), Event::Pending);
    }

    #[test]
    fn file_without_spool_dir_is_rejected() {
        let mut r = Reassembler::new(None);
        let payload = file_payload("f.bin", &[0u8; 30]);
        assert!(
            r.accept("alice", &chunks(1, MessageType::File, &payload, 10)[0])
                .is_err()
        );
    }

    /// Create `name` in `dir` with a modification time older than the sweep grace period.
    fn stale_file(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        let file = File::create(&path).unwrap();
        let old = std::time::SystemTime::now() - SWEEP_GRACE * 2;
        file.set_modified(old).unwrap();
        path
    }

    #[test]
    fn stale_part_file_is_swept_on_startup() {
        let dir = tempfile::tempdir().unwrap();
        let stale = stale_file(dir.path(), ".uc-AbC123xyz789.part");
        let kept = [
            ".hidden",
            ".uc-AbC123xyz789.part.bak",
            ".uc-AbC123xyz78.part",
            ".uc-AbC123xyz7890.part",
            ".uc-AbC123xyz78_.part",
            ".uc-AbC123xyz78-.part",
            "uc-AbC123xyz789.part",
            ".AbC123xyz789.part",
            ".0123456789abcdef.part",
        ]
        .map(|name| stale_file(dir.path(), name));

        Reassembler::new(Some(dir.path().to_path_buf()));

        assert!(!stale.exists());
        assert!(kept.iter().all(|p| p.exists()));
    }

    #[test]
    fn recently_modified_part_file_is_not_swept() {
        let dir = tempfile::tempdir().unwrap();
        let recent = dir.path().join(".uc-AbC123xyz789.part");
        File::create(&recent).unwrap();
        Reassembler::new(Some(dir.path().to_path_buf()));
        assert!(recent.exists());
    }

    #[test]
    fn live_spool_file_is_not_swept_by_another_reassembler() {
        let (dir, mut r) = setup();
        let payload = file_payload("f.bin", &[0u8; 3000]);
        let parts = chunks(0x0123_4567_89ab_cdef, MessageType::File, &payload, 1000);
        r.accept("alice", &parts[0]).unwrap();
        let part = part_files(dir.path()).pop().unwrap();
        assert!(is_part_file_name(
            part.file_name().unwrap().to_str().unwrap()
        ));
        File::options()
            .write(true)
            .open(&part)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - SWEEP_GRACE * 2)
            .unwrap();

        Reassembler::new(Some(dir.path().to_path_buf()));
        assert!(part.exists());

        let events = feed(&mut r, "alice", &parts[1..]);
        assert!(matches!(events.last(), Some(Event::FileReceived { .. })));
        assert_eq!(
            std::fs::read(dir.path().join("f.bin")).unwrap(),
            vec![0u8; 3000]
        );
    }

    #[test]
    fn single_frame_file_without_shared_dir_is_rejected() {
        assert!(Reassembler::new(None).save_file("f.bin", b"x").is_err());
    }

    #[test]
    fn file_header_round_trips() {
        let header = encode_file_header("notes.txt").unwrap();
        assert_eq!(
            parse_file_header(&header).unwrap(),
            ("notes.txt".to_string(), header.len())
        );
        assert!(encode_file_header(&"a".repeat(70_000)).is_err());
    }

    #[test]
    fn parse_file_header_rejects_traversal_and_truncation() {
        assert_eq!(
            parse_file_header(&file_payload("../../etc/passwd", b""))
                .unwrap()
                .0,
            "passwd"
        );
        assert!(parse_file_header(&file_payload("..", b"")).is_err());
        assert!(parse_file_header(&[0u8]).is_err());
        assert!(parse_file_header(&[0u8, 10, b'a']).is_err());
    }

    #[test]
    fn abort_chunk_drops_transfer_and_deletes_part_file() {
        let (dir, mut r) = setup();
        let payload = file_payload("a.bin", &[5u8; 100]);
        let first = ChunkedMessage {
            transfer_id: 7,
            msg_type: MessageType::File,
            total_size: payload.len() as u64 + 50,
            chunk: 0,
            data: &payload,
        };
        r.accept("alice", &first).unwrap();
        assert_eq!(part_files(dir.path()).len(), 1);
        let abort = ChunkedMessage {
            chunk: 1,
            data: &[],
            ..first
        };
        assert_eq!(r.accept("alice", &abort).unwrap(), Event::Cancelled);
        assert!(part_files(dir.path()).is_empty());
        assert_eq!(r.accept("alice", &abort).unwrap(), Event::Pending);
    }

    #[test]
    fn parse_file_header_rejects_overlong_name() {
        // Built by hand: encode_file_header refuses names this long.
        let raw_header =
            |name: &str| [&(name.len() as u16).to_be_bytes()[..], name.as_bytes()].concat();
        assert!(parse_file_header(&raw_header(&"a".repeat(256))).is_err());
        assert!(parse_file_header(&raw_header(&"é".repeat(128))).is_err());
        assert!(parse_file_header(&file_payload(&"a".repeat(255), b"")).is_ok());
    }

    #[test]
    fn encode_file_header_rejects_overlong_name() {
        assert!(encode_file_header(&"a".repeat(256)).is_err());
        assert!(encode_file_header(&"é".repeat(128)).is_err());
        assert!(encode_file_header(&"a".repeat(255)).is_ok());
    }
}
