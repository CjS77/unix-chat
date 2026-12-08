use std::fs::File;
use std::io::{BufReader, Cursor, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crate::chunking::{self, ChunkedMessage, SendOutcome};
use crate::completer::ChatCompleter;
use crate::config;
use crate::crypto;
use crate::error::ChatError;
use crate::protocol;
use crate::protocol::MessageType;
use crate::signal;
use crate::slash_commands;
use crate::slash_commands::Action;
use crate::transfer::{self, Event};
use rustyline::Editor;
use rustyline::error::ReadlineError;
use rustyline::history::DefaultHistory;
use ssh_key::PublicKey;

// ANSI color codes
const COLOR_PEER: &str = "\x1b[36m"; // Cyan for peer messages
const COLOR_SELF: &str = "\x1b[32m"; // Green for own messages
const COLOR_RESET: &str = "\x1b[0m";
const COLOR_SYSTEM: &str = "\x1b[33m"; // Yellow for system messages

/// Run the bidirectional chat loop over an established Unix stream.
/// Blocks until the connection is closed or an error occurs.
pub fn run(
    stream: UnixStream,
    key: &[u8; 32],
    username: &str,
    topic: &str,
    shutdown: Arc<AtomicBool>,
) {
    let write_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{COLOR_SYSTEM}Failed to clone stream: {e}{COLOR_RESET}");
            return;
        }
    };

    let mut rl: Editor<ChatCompleter, DefaultHistory> = match Editor::new() {
        Ok(editor) => editor,
        Err(e) => {
            eprintln!("{COLOR_SYSTEM}Failed to initialise readline: {e}{COLOR_RESET}");
            return;
        }
    };
    rl.set_helper(Some(ChatCompleter::new()));

    let printer = match rl.create_external_printer() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{COLOR_SYSTEM}Failed to create printer: {e}{COLOR_RESET}");
            return;
        }
    };

    // Socket reader thread: reads from socket, decrypts, prints via ExternalPrinter
    let shutdown_rx = Arc::clone(&shutdown);
    let key_copy = *key;
    let username_owned = username.to_string();
    let topic_owned = topic.to_string();
    let reader_handle = thread::spawn(move || {
        socket_reader(
            &stream,
            &key_copy,
            &username_owned,
            &topic_owned,
            &shutdown_rx,
            printer,
        );
    });

    // Main thread: readline input loop
    stdin_writer(write_stream, key, username, topic, &shutdown, &mut rl);

    // Signal reader thread to stop and wait for it
    shutdown.store(true, Ordering::Relaxed);
    let _ = reader_handle.join();
}

fn stdin_writer(
    mut stream: UnixStream,
    key: &[u8; 32],
    username: &str,
    topic: &str,
    shutdown: &AtomicBool,
    rl: &mut Editor<ChatCompleter, DefaultHistory>,
) {
    let prompt = format!("{username}> ");

    loop {
        if signal::shutdown_requested(shutdown) {
            break;
        }

        match rl.readline(&prompt) {
            Ok(line) => {
                if line.is_empty() {
                    continue;
                }
                rl.add_history_entry(&line).ok();

                match slash_commands::try_execute(&line, username) {
                    Action::Continue => print_message(&mut stream, key, username, &line, shutdown),
                    Action::Handled => continue,
                    Action::Quit => break,
                    Action::ShareFile(filename) => {
                        send_file(&mut stream, key, username, topic, &filename, shutdown);
                    }
                    Action::BroadcastPubkey => {
                        broadcast_pubkey(&mut stream, key, username, shutdown);
                    }
                }
            }
            Err(ReadlineError::Interrupted | ReadlineError::Eof) => break,
            Err(e) => {
                eprintln!("{COLOR_SYSTEM}Input error: {e}{COLOR_RESET}");
                break;
            }
        }
    }

    // Shut down the stream so socket_reader unblocks and exits too.
    shutdown.store(true, Ordering::Relaxed);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn print_message(
    stream: &mut UnixStream,
    key: &[u8; 32],
    username: &str,
    line: &str,
    cancel: &AtomicBool,
) {
    // Print own message locally (move cursor up to overwrite the prompt line)
    print!("\x1b[A\x1b[2K");
    println!("{COLOR_SELF}{username}> {line}{COLOR_RESET}");

    let bytes = line.as_bytes();
    let sent = chunking::send_payload(
        stream,
        key,
        username,
        MessageType::Text,
        bytes,
        bytes.len() as u64,
        cancel,
    );
    report_send(sent, "message");
}

/// Print the problem, if any, with a send. Returns true when the whole payload went out.
fn report_send(sent: Result<SendOutcome, ChatError>, what: &str) -> bool {
    match sent {
        Ok(SendOutcome::Complete) => true,
        Ok(SendOutcome::SourceGrew) => {
            eprintln!(
                "{COLOR_SYSTEM}Warning: the {what} grew while it was being sent; only the original size was sent{COLOR_RESET}"
            );
            true
        }
        Ok(SendOutcome::Cancelled) => {
            eprintln!("{COLOR_SYSTEM}Sending the {what} was cancelled{COLOR_RESET}");
            false
        }
        Err(e) => {
            eprintln!("{COLOR_SYSTEM}Send error: {e}{COLOR_RESET}");
            false
        }
    }
}

fn send_file(
    stream: &mut UnixStream,
    key: &[u8; 32],
    username: &str,
    _topic: &str,
    filename: &str,
    cancel: &AtomicBool,
) {
    let path = Path::new(filename);
    let basename = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => {
            eprintln!("{COLOR_SYSTEM}Invalid filename: {filename}{COLOR_RESET}");
            return;
        }
    };

    let (file, file_len) = match File::open(path).and_then(|f| f.metadata().map(|m| (f, m.len()))) {
        Ok(opened) => opened,
        Err(e) => {
            eprintln!("{COLOR_SYSTEM}Cannot read '{filename}': {e}{COLOR_RESET}");
            return;
        }
    };

    let basename_bytes = basename.as_bytes();
    let Ok(name_len) = u16::try_from(basename_bytes.len()) else {
        eprintln!("{COLOR_SYSTEM}Filename too long{COLOR_RESET}");
        return;
    };

    // File payload: [u16 BE filename_len][filename][content], streamed from disk so large files are never held in memory.
    let header: Vec<u8> = name_len
        .to_be_bytes()
        .into_iter()
        .chain(basename_bytes.iter().copied())
        .collect();
    let total_size = header.len() as u64 + file_len;
    if total_size > chunking::MAX_SINGLE_PAYLOAD as u64 {
        println!(
            "{COLOR_SYSTEM}[sharing {basename} ({})...]{COLOR_RESET}",
            format_size(total_size)
        );
    }

    let reader = Cursor::new(header).chain(BufReader::new(file));
    let sent = chunking::send_payload(
        stream,
        key,
        username,
        MessageType::File,
        reader,
        total_size,
        cancel,
    );
    if report_send(sent, "file") {
        println!("{COLOR_SYSTEM}[you shared {basename}]{COLOR_RESET}");
    }
}

fn broadcast_pubkey(stream: &mut UnixStream, key: &[u8; 32], username: &str, cancel: &AtomicBool) {
    let pub_key_path = match config::ssh_pub_key_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{COLOR_SYSTEM}Cannot locate public key: {e}{COLOR_RESET}");
            return;
        }
    };

    let pubkey_bytes = match std::fs::read(&pub_key_path) {
        Ok(data) => data,
        Err(e) => {
            eprintln!(
                "{COLOR_SYSTEM}Cannot read public key '{}': {e}{COLOR_RESET}",
                pub_key_path.display()
            );
            return;
        }
    };

    let total_size = pubkey_bytes.len() as u64;
    let sent = chunking::send_payload(
        stream,
        key,
        username,
        MessageType::PubkeyBroadcast,
        pubkey_bytes.as_slice(),
        total_size,
        cancel,
    );
    if report_send(sent, "public key") {
        println!("{COLOR_SYSTEM}[public key broadcast sent]{COLOR_RESET}");
    }
}

/// Strip control characters that could manipulate the terminal.
/// Preserves printable ASCII, newlines, and valid multi-byte UTF-8.
fn sanitize_for_terminal(input: &str) -> String {
    input
        .chars()
        .filter(|&c| c == '\n' || (c >= ' ' && c != '\x7f' && c != '\r'))
        .collect()
}

fn socket_reader(
    stream: &UnixStream,
    key: &[u8; 32],
    own_username: &str,
    topic: &str,
    shutdown: &AtomicBool,
    printer: impl rustyline::ExternalPrinter,
) {
    let mut reader = BufReader::new(stream);
    let shared_dir = shared_dir(topic);
    let mut inbox = Inbox {
        key,
        own_username,
        reassembler: transfer::Reassembler::new(shared_dir.clone()),
        shared_dir,
        printer,
    };

    loop {
        if signal::shutdown_requested(shutdown) {
            break;
        }

        match protocol::read_message(&mut reader) {
            Ok(Some((msg_type, data))) => inbox.handle_frame(msg_type, &data),
            Ok(None) => break, // Clean disconnect
            Err(e) => {
                if !signal::shutdown_requested(shutdown) {
                    if e.to_string().contains("Interrupted") {
                        continue;
                    }
                    inbox.notice(format!("Read error: {e}"));
                }
                break;
            }
        }
    }
}

/// Directory where files shared in `topic` are saved: `~/unix-chat/shared/<topic>`.
fn shared_dir(topic: &str) -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        Path::new(&home)
            .join("unix-chat")
            .join("shared")
            .join(topic)
    })
}

/// Render a byte count for display, e.g. `512 KiB` or `48.3 MiB`.
fn format_size(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    match bytes {
        b if b < 1024 * 1024 => format!("{} KiB", b.div_ceil(1024)),
        b => format!("{:.1} MiB", b as f64 / MIB),
    }
}

/// Decrypts incoming frames and acts on them, reassembling chunked messages along the way.
struct Inbox<'a, P: rustyline::ExternalPrinter> {
    key: &'a [u8; 32],
    own_username: &'a str,
    shared_dir: Option<PathBuf>,
    reassembler: transfer::Reassembler,
    printer: P,
}

impl<P: rustyline::ExternalPrinter> Inbox<'_, P> {
    fn notice(&mut self, msg: impl std::fmt::Display) {
        let _ = self
            .printer
            .print(format!("{COLOR_SYSTEM}{msg}{COLOR_RESET}"));
    }

    fn handle_frame(&mut self, msg_type: MessageType, data: &[u8]) {
        match crypto::decrypt(self.key, data) {
            Ok((sender, payload)) => self.handle_message(msg_type, &sender, payload),
            Err(e) => self.notice(format!("Decryption error: {e}")),
        }
    }

    /// Act on a decrypted message, whether it arrived in one frame or was reassembled from chunks.
    fn handle_message(&mut self, msg_type: MessageType, sender: &str, payload: Vec<u8>) {
        if msg_type != MessageType::Chunked {
            self.reassembler.forget_sender(sender);
        }
        match msg_type {
            MessageType::Text => self.show_text(sender, &payload),
            MessageType::File => self.save_file(sender, &payload),
            MessageType::PubkeyBroadcast => {
                handle_received_pubkey(sender, &payload, &mut self.printer)
            }
            MessageType::Chunked => self.handle_chunk(sender, &payload),
            MessageType::Unknown(t) => {
                self.notice(format!("Received unknown message type 0x{t:04X}, ignoring"))
            }
        }
    }

    fn show_text(&mut self, sender: &str, message: &[u8]) {
        let safe_msg = sanitize_for_terminal(&String::from_utf8_lossy(message));
        let safe_sender = sanitize_for_terminal(sender);
        let color = if sender == self.own_username {
            COLOR_SELF
        } else {
            COLOR_PEER
        };
        let _ = self
            .printer
            .print(format!("{color}{safe_sender}> {safe_msg}{COLOR_RESET}"));
    }

    fn save_file(&mut self, sender: &str, payload: &[u8]) {
        let Some(dir) = self.shared_dir.clone() else {
            self.notice("HOME not set, cannot save file");
            return;
        };
        let saved = transfer::parse_file_header(payload).and_then(|(name, header_len)| {
            transfer::save_file(&dir, &name, &payload[header_len..]).map(|path| (name, path))
        });
        match saved {
            Ok((name, path)) => self.announce_file(sender, &name, &path),
            Err(e) => self.notice(format!(
                "Cannot save file from {}: {e}",
                sanitize_for_terminal(sender)
            )),
        }
    }

    fn handle_chunk(&mut self, sender: &str, payload: &[u8]) {
        let safe_sender = sanitize_for_terminal(sender);
        let event = ChunkedMessage::decode(payload)
            .and_then(|chunk| self.reassembler.accept(sender, &chunk));
        match event {
            Ok(Event::Pending) => {}
            Ok(Event::FileStarted { name, total }) => {
                let safe_name = sanitize_for_terminal(&name);
                self.notice(format!(
                    "[{safe_sender} is sharing {safe_name} ({})...]",
                    format_size(total)
                ));
            }
            Ok(Event::Cancelled) => {
                self.notice(format!("Transfer from {safe_sender} was cancelled"))
            }
            Ok(Event::FileReceived { name, path }) => self.announce_file(sender, &name, &path),
            Ok(Event::MessageReceived { msg_type, payload }) => {
                self.handle_message(msg_type, sender, payload)
            }
            Err(e) => self.notice(format!("Transfer from {safe_sender} failed: {e}")),
        }
    }

    fn announce_file(&mut self, sender: &str, name: &str, path: &Path) {
        let safe_sender = sanitize_for_terminal(sender);
        let safe_name = sanitize_for_terminal(name);
        let safe_path = sanitize_for_terminal(&path.display().to_string());
        self.notice(format!("[{safe_sender} shared {safe_name} -> {safe_path}]"));
    }
}

fn handle_received_pubkey(
    sender: &str,
    pubkey_bytes: &[u8],
    printer: &mut impl rustyline::ExternalPrinter,
) {
    let safe_sender = sanitize_for_terminal(sender);

    let incoming_key = match validate_pubkey_file(pubkey_bytes, &safe_sender) {
        Ok(key) => key,
        Err(msg) => {
            let _ = printer.print(msg);
            return;
        }
    };

    let dest = match pubkey_dest_path(sender, &safe_sender, printer) {
        Some(p) => p,
        None => return,
    };

    // TOFU: use O_EXCL (create_new) to atomically refuse overwriting an existing key file,
    // avoiding a TOCTOU race between exists() and write().
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
    {
        Ok(mut file) => {
            if let Err(e) = std::io::Write::write_all(&mut file, pubkey_bytes) {
                drop(file);
                let _ = std::fs::remove_file(&dest);
                let _ = printer.print(format!(
                    "{COLOR_SYSTEM}Cannot write pubkey '{}': {e}{COLOR_RESET}",
                    dest.display()
                ));
                return;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            print_tofu_rejection(&dest, &incoming_key, &safe_sender, printer);
            return;
        }
        Err(e) => {
            let _ = printer.print(format!(
                "{COLOR_SYSTEM}Cannot write pubkey '{}': {e}{COLOR_RESET}",
                dest.display()
            ));
            return;
        }
    }

    let fp = incoming_key.fingerprint(ssh_key::HashAlg::Sha256);
    let _ = printer.print(format!(
        "{COLOR_SYSTEM}[{safe_sender} shared their public key -> {} ({fp})]{COLOR_RESET}",
        dest.display()
    ));
}

fn pubkey_dest_path(
    sender: &str,
    safe_sender: &str,
    printer: &mut impl rustyline::ExternalPrinter,
) -> Option<PathBuf> {
    let dir = match config::pubkey_dir() {
        Ok(d) => d,
        Err(e) => {
            let _ = printer.print(format!(
                "{COLOR_SYSTEM}Cannot determine pubkey directory: {e}{COLOR_RESET}"
            ));
            return None;
        }
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        let _ = printer.print(format!(
            "{COLOR_SYSTEM}Cannot create directory '{}': {e}{COLOR_RESET}",
            dir.display()
        ));
        return None;
    }
    match config::sanitize_peer_name(sender) {
        Ok(safe) => Some(dir.join(format!("id_ed25519_unix_chat_{safe}.pub"))),
        Err(e) => {
            let _ = printer.print(format!(
                "{COLOR_SYSTEM}[{safe_sender}] rejected pubkey broadcast: {e}{COLOR_RESET}"
            ));
            None
        }
    }
}

fn print_tofu_rejection(
    dest: &Path,
    incoming_key: &PublicKey,
    safe_sender: &str,
    printer: &mut impl rustyline::ExternalPrinter,
) {
    let incoming_fp = incoming_key.fingerprint(ssh_key::HashAlg::Sha256);
    let existing_fp = ssh_key::PublicKey::read_openssh_file(dest)
        .map(|k| k.fingerprint(ssh_key::HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "<unreadable>".into());
    let _ = printer.print(format!(
        "{COLOR_SYSTEM}[{safe_sender}] already has a public key on file — refusing to overwrite.\n  \
         Existing : {existing_fp}\n  \
         Incoming : {incoming_fp}\n  \
         File     : {}\n  \
         If you trust the new key, verify it out of band, delete the file, and ask them to resend.{COLOR_RESET}",
        dest.display()
    ));
}

fn validate_pubkey_file(pubkey_bytes: &[u8], user: &String) -> Result<PublicKey, String> {
    // Validate that the payload is a well-formed OpenSSH Ed25519 public key
    let pubkey_str = std::str::from_utf8(pubkey_bytes).map_err(|e| {
        format!(
            "{COLOR_SYSTEM}[{user}] rejected pubkey broadcast: not valid UTF-8. {e}{COLOR_RESET}"
        )
    })?;
    let pub_key = ssh_key::PublicKey::from_openssh(pubkey_str).map_err(|e| {
        format!("{COLOR_SYSTEM}[{user}] rejected pubkey broadcast: invalid OpenSSH public key: {e}{COLOR_RESET}")
    })?;
    if pub_key.algorithm().is_ed25519() {
        Ok(pub_key)
    } else {
        Err(format!(
            "{COLOR_SYSTEM}[{user}] rejected pubkey broadcast: expected Ed25519, got {}{COLOR_RESET}",
            pub_key.algorithm()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_escape_sequences() {
        assert_eq!(
            sanitize_for_terminal("hello\x1b[31mred\x1b[0m"),
            "hello[31mred[0m"
        );
    }

    #[test]
    fn strips_bell_and_other_control_chars() {
        assert_eq!(
            sanitize_for_terminal("normal\x07bell\x01start"),
            "normalbellstart"
        );
    }

    #[test]
    fn preserves_newlines() {
        assert_eq!(sanitize_for_terminal("line1\nline2"), "line1\nline2");
    }

    #[test]
    fn preserves_unicode() {
        assert_eq!(sanitize_for_terminal("hello 🌍 world"), "hello 🌍 world");
    }

    #[test]
    fn strips_del() {
        assert_eq!(sanitize_for_terminal("abc\x7fdef"), "abcdef");
    }
}
