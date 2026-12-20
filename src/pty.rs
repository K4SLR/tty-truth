use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::thread;

use portable_pty::{Child, CommandBuilder, ExitStatus, PtySize, native_pty_system};

use crate::{MAX_COLS, MAX_PTY_ROWS, PtyRunConfig, StreamCapture};

const READ_CHUNK_SIZE: usize = 8192;
const MAX_DSR_RESPONSES: usize = 4;
const DSR_REPLY: &[u8] = b"\x1b[1;1R";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyError {
    OpenPty(String),
    SpawnFailed(String),
    ReaderSetup(String),
    WaitFailed(String),
    ReadFailed(String),
}

impl fmt::Display for PtyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenPty(msg) => write!(f, "failed to open PTY: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn command: {msg}"),
            Self::ReaderSetup(msg) => write!(f, "failed to setup PTY reader: {msg}"),
            Self::WaitFailed(msg) => write!(f, "failed to wait for child: {msg}"),
            Self::ReadFailed(msg) => write!(f, "failed to read PTY output: {msg}"),
        }
    }
}

impl Error for PtyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRunOutput {
    pub capture: StreamCapture,
    pub exit_code: u8,
}

pub fn map_child_exit_code(exit_code: u32, signaled: bool) -> u8 {
    if signaled {
        return 1;
    }
    if exit_code == 0 {
        return 0;
    }
    u8::try_from(exit_code).unwrap_or(1)
}

fn advance_dsr_state(state: u8, byte: u8) -> (u8, bool) {
    match (state, byte) {
        (_, 0x1b) => (1, false),
        (1, b'[') => (2, false),
        (2, b'6') => (3, false),
        (3, b'n') => (0, true),
        _ => (0, false),
    }
}

fn drain_reader<R: Read, W: Write>(
    mut reader: R,
    mut writer: Option<W>,
    max_bytes: usize,
) -> io::Result<StreamCapture> {
    let mut bytes = Vec::with_capacity(max_bytes.min(READ_CHUNK_SIZE));
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    let mut observed_bytes: usize = 0;
    let mut exceeded_max_bytes = false;
    let mut dsr_state: u8 = 0;
    let mut dsr_responses: usize = 0;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if writer.is_some()
                    && let Some(read_slice) = chunk.get(..n)
                {
                    for &byte in read_slice {
                        let (next_state, matched) = advance_dsr_state(dsr_state, byte);
                        dsr_state = next_state;
                        if matched {
                            let write_ok = if let Some(w) = writer.as_mut() {
                                w.write_all(DSR_REPLY).is_ok() && w.flush().is_ok()
                            } else {
                                false
                            };
                            dsr_responses = dsr_responses.saturating_add(1);
                            if !write_ok || dsr_responses >= MAX_DSR_RESPONSES {
                                writer = None;
                                break;
                            }
                        }
                    }
                }
                observed_bytes = observed_bytes.saturating_add(n);
                let remaining = max_bytes.saturating_sub(bytes.len());
                let to_copy = remaining.min(n);
                if to_copy > 0
                    && let Some(slice) = chunk.get(..to_copy)
                {
                    bytes.extend_from_slice(slice);
                }
                if observed_bytes > max_bytes || n > remaining {
                    exceeded_max_bytes = true;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
            #[cfg(unix)]
            Err(err) if err.raw_os_error() == Some(5) => break,
            Err(err) => return Err(err),
        }
    }

    Ok(StreamCapture {
        bytes,
        observed_bytes,
        max_bytes,
        exceeded_max_bytes,
    })
}

trait ManagedChild {
    type Status;

    fn kill_child(&mut self) -> io::Result<()>;
    fn wait_child(&mut self) -> io::Result<Self::Status>;
}

impl ManagedChild for Box<dyn Child + Send + Sync> {
    type Status = ExitStatus;

    fn kill_child(&mut self) -> io::Result<()> {
        self.as_mut().kill()
    }

    fn wait_child(&mut self) -> io::Result<Self::Status> {
        self.as_mut().wait()
    }
}

struct ChildGuard<C: ManagedChild> {
    child: Option<C>,
}

impl<C: ManagedChild> ChildGuard<C> {
    fn new(child: C) -> Self {
        Self { child: Some(child) }
    }

    fn wait(&mut self) -> io::Result<C::Status> {
        let Some(child) = self.child.as_mut() else {
            return Err(io::Error::other("child process already waited"));
        };
        let status = child.wait_child()?;
        self.child = None;
        Ok(status)
    }
}

impl<C: ManagedChild> Drop for ChildGuard<C> {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill_child();
            let _ = child.wait_child();
        }
    }
}

pub fn run_pty(
    program: &str,
    args: &[String],
    config: &PtyRunConfig,
) -> Result<PtyRunOutput, PtyError> {
    let cols = u16::try_from(config.cols.clamp(1, MAX_COLS)).unwrap_or(u16::MAX);
    let rows = u16::try_from(config.rows.clamp(1, MAX_PTY_ROWS)).unwrap_or(u16::MAX);

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|err| PtyError::OpenPty(err.to_string()))?;

    let mut cmd = CommandBuilder::new(program);
    cmd.args(args);
    if let Ok(cwd) = std::env::current_dir() {
        cmd.cwd(cwd);
    }

    let mut child = ChildGuard::new(
        pair.slave
            .spawn_command(cmd)
            .map_err(|err| PtyError::SpawnFailed(err.to_string()))?,
    );
    drop(pair.slave);

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|err| PtyError::ReaderSetup(err.to_string()))?;
    // ConPTY blocks startup until the host answers its initial CSI 6n cursor query.
    #[cfg(windows)]
    let writer = Some(
        pair.master
            .take_writer()
            .map_err(|err| PtyError::ReaderSetup(err.to_string()))?,
    );
    #[cfg(not(windows))]
    let writer: Option<io::Sink> = None;

    let max_bytes = config.max_bytes;
    let reader_thread = thread::Builder::new()
        .spawn(move || drain_reader(reader, writer, max_bytes))
        .map_err(|err| PtyError::ReaderSetup(err.to_string()))?;

    let status = child
        .wait()
        .map_err(|err| PtyError::WaitFailed(err.to_string()))?;
    // Drop master after child exits so Windows ConPTY flushes output and delivers EOF.
    drop(pair.master);

    let capture = reader_thread
        .join()
        .map_err(|_| PtyError::ReadFailed("PTY reader thread panicked".to_string()))?
        .map_err(|err| PtyError::ReadFailed(err.to_string()))?;

    let exit_code = map_child_exit_code(status.exit_code(), status.signal().is_some());
    Ok(PtyRunOutput { capture, exit_code })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::Cursor;
    use std::rc::Rc;

    use super::*;

    struct ChunkedReader {
        chunks: VecDeque<Vec<u8>>,
    }

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(mut front) = self.chunks.pop_front() else {
                return Ok(0);
            };
            let to_copy = front.len().min(buf.len());
            buf[..to_copy].copy_from_slice(&front[..to_copy]);
            if to_copy < front.len() {
                self.chunks.push_front(front.split_off(to_copy));
            }
            Ok(to_copy)
        }
    }

    struct FakeChild {
        events: Rc<RefCell<Vec<&'static str>>>,
        fail_wait: bool,
    }

    impl ManagedChild for FakeChild {
        type Status = ();

        fn kill_child(&mut self) -> io::Result<()> {
            self.events.borrow_mut().push("kill");
            Ok(())
        }

        fn wait_child(&mut self) -> io::Result<Self::Status> {
            self.events.borrow_mut().push("wait");
            if self.fail_wait {
                Err(io::Error::other("simulated wait failure"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn child_guard_kills_and_waits_on_early_drop() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let guard = ChildGuard::new(FakeChild {
            events: Rc::clone(&events),
            fail_wait: false,
        });
        drop(guard);
        assert_eq!(*events.borrow(), ["kill", "wait"]);
    }

    #[test]
    fn child_guard_disarms_after_successful_wait() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut guard = ChildGuard::new(FakeChild {
            events: Rc::clone(&events),
            fail_wait: false,
        });
        assert!(guard.wait().is_ok());
        assert!(guard.wait().is_err());
        drop(guard);
        assert_eq!(*events.borrow(), ["wait"]);
    }

    #[test]
    fn child_guard_cleans_up_after_failed_wait() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut guard = ChildGuard::new(FakeChild {
            events: Rc::clone(&events),
            fail_wait: true,
        });
        assert!(guard.wait().is_err());
        drop(guard);
        assert_eq!(*events.borrow(), ["wait", "kill", "wait"]);
    }

    #[test]
    fn map_child_exit_code_handles_zero_valid_overflow_and_signals() {
        assert_eq!(map_child_exit_code(0, false), 0);
        assert_eq!(map_child_exit_code(42, false), 42);
        assert_eq!(map_child_exit_code(255, false), 255);
        assert_eq!(map_child_exit_code(256, false), 1);
        assert_eq!(map_child_exit_code(u32::MAX, false), 1);
        assert_eq!(map_child_exit_code(0, true), 1);
        assert_eq!(map_child_exit_code(42, true), 1);
    }

    #[test]
    fn drain_reader_handles_zero_cap() {
        let empty =
            drain_reader(Cursor::new(Vec::<u8>::new()), None::<io::Sink>, 0).expect("empty stream");
        assert!(empty.bytes.is_empty());
        assert_eq!(empty.observed_bytes, 0);
        assert_eq!(empty.max_bytes, 0);
        assert!(!empty.exceeded_max_bytes);

        let non_empty = drain_reader(Cursor::new(b"abc".to_vec()), None::<io::Sink>, 0)
            .expect("non-empty stream");
        assert!(non_empty.bytes.is_empty());
        assert_eq!(non_empty.observed_bytes, 3);
        assert_eq!(non_empty.max_bytes, 0);
        assert!(non_empty.exceeded_max_bytes);
    }

    #[test]
    fn drain_reader_handles_exact_and_plus_one_boundaries() {
        let exact = drain_reader(Cursor::new(b"12345678".to_vec()), None::<io::Sink>, 8)
            .expect("exact boundary");
        assert_eq!(exact.bytes, b"12345678");
        assert_eq!(exact.observed_bytes, 8);
        assert_eq!(exact.max_bytes, 8);
        assert!(!exact.exceeded_max_bytes);

        let over = drain_reader(Cursor::new(b"123456789".to_vec()), None::<io::Sink>, 8)
            .expect("plus-one boundary");
        assert_eq!(over.bytes, b"12345678");
        assert_eq!(over.observed_bytes, 9);
        assert_eq!(over.max_bytes, 8);
        assert!(over.exceeded_max_bytes);
    }

    #[test]
    fn drain_reader_drains_large_stream_without_storing_past_cap() {
        let payload = vec![b'x'; 32 * 1024];
        let capture =
            drain_reader(Cursor::new(payload), None::<io::Sink>, 64).expect("large stream");
        assert_eq!(capture.bytes.len(), 64);
        assert!(capture.bytes.iter().all(|&b| b == b'x'));
        assert_eq!(capture.observed_bytes, 32 * 1024);
        assert_eq!(capture.max_bytes, 64);
        assert!(capture.exceeded_max_bytes);
    }

    #[test]
    fn drain_reader_answers_split_dsr_and_enforces_response_cap() {
        let reader = ChunkedReader {
            chunks: VecDeque::from(vec![
                b"hi\x1b".to_vec(),
                b"\x1b[".to_vec(),
                b"6".to_vec(),
                b"nworld".to_vec(),
            ]),
        };
        let mut reply_buf = Vec::new();
        let capture = drain_reader(reader, Some(&mut reply_buf), 128).expect("split DSR stream");
        assert_eq!(capture.bytes, b"hi\x1b\x1b[6nworld");
        assert_eq!(reply_buf, DSR_REPLY);

        let spam = b"\x1b[6n".repeat(10);
        let mut capped_buf = Vec::new();
        let capped =
            drain_reader(Cursor::new(spam.clone()), Some(&mut capped_buf), 1024).expect("DSR spam");
        assert_eq!(capped.observed_bytes, spam.len());
        assert_eq!(capped_buf, DSR_REPLY.repeat(MAX_DSR_RESPONSES));
    }
}
