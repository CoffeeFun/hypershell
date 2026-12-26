//! Windows foreground execution through the shared runtime.

use crate::{
    audit::{Audit, AuditMode},
    platform, profile, run_diagnostics,
};
use hypershell_core::execution::{ExecutionBackend, ExecutionError, JobSpec, TerminationReason};
use std::{
    ffi::{OsStr, OsString},
    io::IsTerminal,
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
    path::Path,
    process::ExitCode,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::ERROR_INVALID_HANDLE,
    Globalization::{MultiByteToWideChar, CP_OEMCP},
    System::Console::{GetConsoleMode, SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT},
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub(crate) struct InterruptibleWriter(Box<dyn Write>);

impl InterruptibleWriter {
    pub(crate) fn new(fd: i32) -> io::Result<Self> {
        match fd {
            1 => Ok(Self(Box::new(io::stdout()))),
            2 => Ok(Self(Box::new(io::stderr()))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid output stream",
            )),
        }
    }
}

impl Write for InterruptibleWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

unsafe extern "system" fn console_interrupt(event: u32) -> i32 {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        INTERRUPTED.store(true, Ordering::Release);
        1
    } else {
        0
    }
}

pub(crate) struct SignalHandlers(bool);
impl SignalHandlers {
    pub(crate) fn install() -> io::Result<Self> {
        INTERRUPTED.store(false, Ordering::Release);
        // SAFETY: the static callback only touches an atomic.
        if unsafe { SetConsoleCtrlHandler(Some(console_interrupt), 1) } != 0 {
            return Ok(Self(true));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_HANDLE as i32) {
            return Ok(Self(false));
        }
        Err(error)
    }
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        // SAFETY: remove the same callback installed above.
        if self.0 && unsafe { SetConsoleCtrlHandler(Some(console_interrupt), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.0 = false;
        Ok(())
    }
}
impl Drop for SignalHandlers {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}
pub(crate) fn interrupted_signal() -> i32 {
    if INTERRUPTED.load(Ordering::Acquire) {
        2
    } else {
        0
    }
}

fn decode_legacy_output(bytes: &[u8], code_page: u32) -> io::Result<String> {
    let len = i32::try_from(bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "console output exceeds Win32 size limit",
        )
    })?;
    // SAFETY: the input slice is readable for len bytes. A null output queries the size.
    let needed =
        unsafe { MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut wide = vec![0; needed as usize];
    // SAFETY: wide is writable for the requested number of UTF-16 code units.
    let written = unsafe {
        MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed)
    };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&wide[..written as usize]))
}

struct WorkloadOutput<W> {
    writer: W,
    console_code_page: Option<u32>,
    pending: Vec<u8>,
}

impl<W: Write> WorkloadOutput<W> {
    fn new(writer: W) -> Self
    where
        W: AsRawHandle,
    {
        let mut mode = 0;
        // SAFETY: the stream supplies the handle and mode is a writable DWORD.
        let console = unsafe { GetConsoleMode(writer.as_raw_handle(), &mut mode) } != 0;
        Self {
            writer,
            console_code_page: console.then_some(CP_OEMCP),
            pending: Vec::new(),
        }
    }

    fn write(&mut self, bytes: &[u8], eof: bool) -> io::Result<()> {
        if let Some(code_page) = self.console_code_page {
            let mut joined = std::mem::take(&mut self.pending);
            let bytes = if joined.is_empty() {
                bytes
            } else {
                joined.extend_from_slice(bytes);
                &joined
            };
            match std::str::from_utf8(bytes) {
                Ok(_) => self.writer.write_all(bytes)?,
                Err(error) if !eof && error.error_len().is_none() => {
                    // A pipe read can split a UTF-8 scalar. Defer only its last 1–3 bytes.
                    let (valid, tail) = bytes.split_at(error.valid_up_to());
                    self.pending.extend_from_slice(tail);
                    self.writer.write_all(valid)?;
                }
                Err(_) => {
                    // Tools such as cmd.exe can write OEM bytes, including at EOF.
                    let text = decode_legacy_output(bytes, code_page)?;
                    self.writer.write_all(text.as_bytes())?;
                }
            }
        } else {
            self.writer.write_all(bytes)?;
        }
        self.writer.flush()
    }
}

pub fn run(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    stdin: bool,
    workspace_defaulted: bool,
    argv: Vec<OsString>,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    let snapshot = match profile::prepare(selector, options, true, cwd) {
        Ok(snapshot) => snapshot,
        Err(profile::Error::Io(error)) => return Err(error),
        Err(profile::Error::Rejected(error)) => {
            let hint = if workspace_defaulted
                && options
                    .workspace
                    .as_deref()
                    .and_then(Path::to_str)
                    .is_some_and(|workspace| error.contains(workspace))
            {
                " (--workspace defaulted to the current directory; pass --workspace to choose another)"
            } else {
                ""
            };
            eprintln!("hypershell: profile rejected: {error}{hint}");
            return Ok(ExitCode::from(126));
        }
    };
    let interactive = !stdin
        && matches!(snapshot.backend(), "windows.mxc" | "windows.legacy")
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && io::stderr().is_terminal();
    let mut job = JobSpec::new(Arc::new(snapshot), argv);
    job.interactive_stdio = interactive;
    job.timeout = options.timeout_ms.map(Duration::from_millis);
    job.resources = options.resources;
    job.max_output_bytes = options.max_output_bytes;
    let output = if !interactive && job.snapshot.backend() == "windows.legacy" {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        job.forward_output = Some(tx);
        Some(rx)
    } else {
        None
    };
    if stdin {
        const LIMIT: usize = 1024 * 1024;
        let mut bytes = Vec::new();
        io::stdin()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stdin exceeds 1 MiB",
            ));
        }
        job.stdin = Some(bytes);
    }
    let mut signals = SignalHandlers::install()?;
    let mut audit =
        Audit::for_policy(&job.snapshot, audit_log, AuditMode::Run { no_notify: true })?;
    let (runtime, _, probe) = platform::runtime_for(&job.snapshot)?;
    let result = (|| {
        let prepared = match runtime.prepare(&job) {
            Ok(prepared) => prepared,
            Err(error) => {
                audit.policy("run", &job.snapshot, &probe, None, Some(&error))?;
                run_diagnostics::write_execution_failure(&mut io::stderr().lock(), &error)?;
                return Ok(ExitCode::from(error.exit_code() as u8));
            }
        };
        if let Err(error) = audit.policy(
            "run",
            &job.snapshot,
            &probe,
            Some((
                prepared.enforcement_report(),
                prepared.policy_hash(),
                prepared.id(),
                prepared.expansion(),
            )),
            None,
        ) {
            prepared.discard().map_err(io::Error::other)?;
            return Err(error);
        }
        if interrupted_signal() != 0 {
            prepared.discard().map_err(io::Error::other)?;
            return Ok(ExitCode::from(130));
        }
        let details = &prepared.enforcement_report().details;
        if let Some(warnings) = details["filesystem_deny_glob_warnings"].as_array() {
            let mut stderr = io::stderr().lock();
            for warning in warnings.iter().filter_map(serde_json::Value::as_str) {
                let _ = writeln!(stderr, "hypershell: warning: {warning}");
            }
        }
        let timeout = prepared.effective_timeout();
        let mut console = if interactive {
            match ConsoleTerminal::new() {
                Ok(console) => Some(console),
                Err(error) => {
                    prepared.discard().map_err(io::Error::other)?;
                    return Err(error);
                }
            }
        } else {
            None
        };
        let handle = runtime.execute(prepared).map_err(io::Error::other)?;
        let mut stdout = WorkloadOutput::new(io::stdout());
        let mut stderr = WorkloadOutput::new(io::stderr());
        let mut drain = || -> io::Result<()> {
            use hypershell_core::backend::OutputStream;
            if let Some(rx) = &output {
                for (stream, bytes) in rx.try_iter().take(64) {
                    match stream {
                        OutputStream::Stdout => stdout.write(&bytes, false)?,
                        OutputStream::Stderr => stderr.write(&bytes, false)?,
                    }
                }
            }
            Ok(())
        };
        let mut cancellation_requested = false;
        let result = loop {
            drain()?;
            if let Some(console) = &mut console {
                console.pump(&handle)?;
            }
            if !cancellation_requested && interrupted_signal() != 0 {
                runtime
                    .terminate(handle.id(), TerminationReason::Killed)
                    .map_err(io::Error::other)?;
                cancellation_requested = true;
            }
            match runtime.wait(&handle, Duration::from_millis(50)) {
                Err(ExecutionError::WaitTimeout) => continue,
                outcome => break outcome.map_err(io::Error::other)?,
            }
        };
        if let Some(console) = &mut console {
            console.pump(&handle)?;
            console.flush_output(true)?;
            console.completed = matches!(result.reason, TerminationReason::Exited { .. });
        }
        let mirrored = console
            .as_ref()
            .is_some_and(|console| console.terminal.is_some());
        drop(console);
        audit.exited(&job.snapshot, &result, timeout)?;
        if output.is_some() {
            drain()?;
            stdout.write(&[], true)?;
            stderr.write(&[], true)?;
        } else {
            if !mirrored {
                stdout.write(&result.stdout, true)?;
            }
            stderr.write(&result.stderr, true)?;
        }
        run_diagnostics::write_termination(&mut io::stderr().lock(), &result)?;
        let code = if cancellation_requested {
            130
        } else {
            cli_exit_status(result.exit_code)
        };
        Ok(ExitCode::from(code))
    })();
    runtime.shutdown().map_err(io::Error::other)?;
    signals.restore()?;
    result
}

#[cfg(test)]
mod tests {
    use super::{decode_legacy_output, WorkloadOutput};

    fn console(code_page: u32) -> WorkloadOutput<Vec<u8>> {
        WorkloadOutput {
            writer: Vec::new(),
            console_code_page: Some(code_page),
            pending: Vec::new(),
        }
    }

    #[test]
    fn streams_utf8_across_every_byte_boundary() {
        let mut out = console(437);
        let text = "前缀中文🙂\r\n";
        for (i, byte) in text.as_bytes().iter().enumerate() {
            out.write(&[*byte], false).unwrap();
            let end = i + 1 - out.pending.len();
            assert_eq!(out.writer, &text.as_bytes()[..end]);
            assert_eq!(out.pending.is_empty(), text.is_char_boundary(i + 1));
        }
        out.write(&[], true).unwrap();
        assert_eq!(out.writer, text.as_bytes());
    }

    #[test]
    fn interleaved_streams_keep_separate_utf8_tails() {
        let mut stdout = console(437);
        let mut stderr = console(437);
        let chinese = "中".as_bytes();
        let emoji = "🙂".as_bytes();
        stdout.write(b"out:\xe4", false).unwrap();
        stderr.write(&emoji[..3], false).unwrap();
        assert_eq!(stdout.writer, b"out:");
        assert!(stderr.writer.is_empty());
        stdout.write(&chinese[1..], false).unwrap();
        stderr.write(&emoji[3..], false).unwrap();
        assert_eq!(stdout.writer, "out:中".as_bytes());
        assert_eq!(stderr.writer, emoji);
    }

    #[test]
    fn invalid_utf8_falls_back_to_oem_including_pending_bytes() {
        let mut out = console(936);
        out.write(b"\xd6", false).unwrap();
        out.write(b"\xd0\xce\xc4", false).unwrap();
        assert_eq!(out.writer, "中文".as_bytes());
        assert!(out.pending.is_empty());
        out.write("🙂".as_bytes(), false).unwrap();
        assert_eq!(out.writer, "中文🙂".as_bytes());
    }

    #[test]
    fn eof_decodes_incomplete_tail_as_oem_once() {
        let mut out = console(437);
        out.write(b"prefix:\xe4\xb8", false).unwrap();
        assert_eq!(out.writer, b"prefix:");
        out.write(&[], true).unwrap();
        out.write(&[], true).unwrap();
        let tail = decode_legacy_output(b"\xe4\xb8", 437).unwrap();
        assert_eq!(out.writer, format!("prefix:{tail}").as_bytes());
    }

    #[test]
    fn complete_output_uses_whole_buffer_oem_fallback() {
        let mut out = console(437);
        let bytes = b"\xc3\xa9\xe4";
        out.write(bytes, true).unwrap();
        let expected = decode_legacy_output(bytes, 437).unwrap();
        assert_eq!(out.writer, expected.as_bytes());
    }

    #[test]
    fn redirected_output_passes_binary_chunks_through_immediately() {
        let mut out = WorkloadOutput {
            writer: Vec::new(),
            console_code_page: None,
            pending: Vec::new(),
        };
        out.write(b"\0\xe4\xb8", false).unwrap();
        assert_eq!(out.writer, b"\0\xe4\xb8");
        out.write(b"\xad\xff\xf0", false).unwrap();
        out.write(&[], true).unwrap();
        assert_eq!(out.writer, b"\0\xe4\xb8\xad\xff\xf0");
    }

    #[test]
    fn decodes_cp936_workload_output() {
        assert_eq!(
            decode_legacy_output(b"\xc4\xbf\xc2\xbc\r\n", 936).unwrap(),
            "目录\r\n"
        );
    }
}

// ExitCode stores only eight bits. Preserve a failure even when the Windows
// process exit status has a zero low byte (for example, 0xffff0000).
fn cli_exit_status(status: i32) -> u8 {
    let code = status as u8;
    if status != 0 && code == 0 {
        1
    } else {
        code
    }
}

#[cfg(test)]
mod exit_status_tests {
    use super::cli_exit_status;

    #[test]
    fn nonzero_windows_status_never_becomes_success() {
        assert_eq!(cli_exit_status(0), 0);
        assert_eq!(cli_exit_status(125), 125);
        assert_eq!(cli_exit_status(256), 1);
        assert_eq!(cli_exit_status(0xffff0000u32 as i32), 1);
    }
}

// Some ConPTY versions encode ESC as a key-down/key-up pair, or wrap
// each character of a terminal control sequence in a synthetic key record.
const WIN32_ESCAPE: &[u8] = b"\x1b[27;1;27;1;0;1_\x1b[27;1;27;0;0;1_";
const WIN32_SYNTHETIC_KEY: &[u8] = b"\x1b[0;0;";
const WIN32_SYNTHETIC_KEY_END: &[u8] = b";1;0;1_";
const WIN32_SYNTHETIC_ESCAPE: &[u8] = b"\x1b[0;0;27;1;0;1_";

enum Sequence<T> {
    Incomplete,
    Complete(T),
    Other,
}

// Only restore SGR mouse reports and bracketed paste boundaries. Ordinary
// Home, cursor and function keys retain their original Win32 input records.
fn terminal_sequence(input: &[u8]) -> Sequence<usize> {
    for marker in [b"[200~", b"[201~"] {
        if input.starts_with(marker) {
            return Sequence::Complete(marker.len());
        }
        if marker.starts_with(input) {
            return Sequence::Incomplete;
        }
    }
    let Some(params) = input.strip_prefix(b"[<") else {
        return Sequence::Other;
    };
    let count = params.iter().take(32).take_while(|&&b| b.is_ascii_digit() || b == b';').count();
    if count == params.len() {
        return Sequence::Incomplete;
    }
    let mut fields = params[..count].split(|&b| b == b';');
    if matches!(params.get(count), Some(b'M' | b'm'))
        && (0..3).all(|_| fields.next().is_some_and(|field| !field.is_empty()))
        && fields.next().is_none()
    {
        return Sequence::Complete(2 + count + 1);
    }
    Sequence::Other
}

fn win32_terminal_sequence(input: &[u8]) -> Sequence<(usize, Vec<u8>)> {
    if !input.starts_with(WIN32_SYNTHETIC_ESCAPE) {
        return if WIN32_SYNTHETIC_ESCAPE.starts_with(input) {
            Sequence::Incomplete
        } else {
            Sequence::Other
        };
    }
    let mut consumed = WIN32_SYNTHETIC_ESCAPE.len();
    let mut bytes = vec![0x1b];
    // Two CSI bytes, at most 32 parameter bytes and the terminator.
    for _ in 0..35 {
        let rest = &input[consumed..];
        let Some(record) = rest.strip_prefix(WIN32_SYNTHETIC_KEY) else {
            return if WIN32_SYNTHETIC_KEY.starts_with(rest) {
                Sequence::Incomplete
            } else {
                Sequence::Other
            };
        };
        let digits = record.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 3 {
            return Sequence::Other;
        }
        if digits == record.len() {
            return Sequence::Incomplete;
        }
        let Some(ch) = std::str::from_utf8(&record[..digits])
            .ok()
            .and_then(|value| value.parse::<u8>().ok())
        else {
            return Sequence::Other;
        };
        let end = &record[digits..];
        if !end.starts_with(WIN32_SYNTHETIC_KEY_END) {
            return if WIN32_SYNTHETIC_KEY_END.starts_with(end) {
                Sequence::Incomplete
            } else {
                Sequence::Other
            };
        }
        consumed += WIN32_SYNTHETIC_KEY.len() + digits + WIN32_SYNTHETIC_KEY_END.len();
        bytes.push(ch);
        match terminal_sequence(&bytes[1..]) {
            Sequence::Incomplete => {}
            Sequence::Complete(_) => return Sequence::Complete((consumed, bytes)),
            Sequence::Other => return Sequence::Other,
        }
    }
    Sequence::Other
}

fn console_input_ready(bytes: &mut Vec<u8>) -> usize {
    let mut pos = 0;
    while let Some(offset) = bytes[pos..].iter().position(|&b| b == 0x1b) {
        pos += offset;
        let tail = &bytes[pos..];
        match win32_terminal_sequence(tail) {
            Sequence::Incomplete => return pos,
            Sequence::Complete((consumed, sequence)) => {
                let len = sequence.len();
                bytes.splice(pos..pos + consumed, sequence);
                pos += len;
                continue;
            }
            Sequence::Other => {}
        }
        if WIN32_ESCAPE.starts_with(tail) {
            return pos;
        }
        let escape = if tail.starts_with(WIN32_ESCAPE) { WIN32_ESCAPE.len() } else { 1 };
        match terminal_sequence(&tail[escape..]) {
            Sequence::Incomplete => return pos,
            Sequence::Complete(len) => {
                if escape > 1 {
                    bytes.drain(pos + 1..pos + escape);
                }
                pos += len + 1;
            }
            Sequence::Other => pos += 1,
        }
    }
    bytes.len()
}

/// Console mode and input relay shared by MXC and Legacy.
struct ConsoleTerminal {
    input_handle: usize,
    output: io::Stdout,
    input_mode: u32,
    output_mode: u32,
    stop: Arc<AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
    keys: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
    terminal: Option<Arc<dyn hypershell_core::backend::JobTerminal>>,
    pending: Vec<u8>,
    escape_since: Option<Instant>,
    output_pending: Vec<u8>,
    size: [i16; 2],
    completed: bool,
}

impl ConsoleTerminal {
    fn new() -> io::Result<Self> {
        use windows_sys::Win32::System::Console::*;
        let input = io::stdin();
        let output = io::stdout();
        let mut input_mode = 0;
        let mut output_mode = 0;
        unsafe {
            if GetConsoleMode(input.as_raw_handle(), &mut input_mode) == 0
                || GetConsoleMode(output.as_raw_handle(), &mut output_mode) == 0
            {
                return Err(io::Error::last_os_error());
            }
            // Match the pseudoconsole's deferred wrap at the last column.
            if SetConsoleMode(
                output.as_raw_handle(),
                output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            // Forward Ctrl-C as a key to the guest application. Ctrl-Break
            // remains a host cancellation event.
            let raw = (input_mode
                & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            if SetConsoleMode(input.as_raw_handle(), raw) == 0 {
                let error = io::Error::last_os_error();
                SetConsoleMode(output.as_raw_handle(), output_mode);
                return Err(error);
            }
        }
        Ok(Self {
            input_handle: input.as_raw_handle() as usize,
            output,
            input_mode,
            output_mode,
            stop: Arc::new(AtomicBool::new(false)),
            reader: None,
            keys: None,
            terminal: None,
            pending: Vec::new(),
            escape_since: None,
            output_pending: Vec::new(),
            size: [0, 0],
            completed: false,
        })
    }

    fn pump(&mut self, handle: &hypershell_core::execution::JobHandle) -> io::Result<()> {
        use windows_sys::Win32::System::Console::*;
        if self.terminal.is_none() {
            self.terminal = handle.terminal();
            if self.terminal.is_some() {
                let (tx, rx) = std::sync::mpsc::sync_channel(16);
                let stop = self.stop.clone();
                self.keys = Some(rx);
                let input_handle = self.input_handle;
                self.reader = Some(std::thread::spawn(move || {
                    // Leave space for a retained prefix in a 4096-byte terminal
                    // frame even if each UTF-16 unit expands to three UTF-8 bytes.
                    let mut buffer = [0u16; 1024];
                    let mut high_surrogate = None;
                    while !stop.load(Ordering::Acquire) {
                        let mut count = 0;
                        let ok = unsafe {
                            ReadConsoleW(
                                input_handle as _,
                                buffer.as_mut_ptr().cast(),
                                buffer.len() as u32,
                                &mut count,
                                ptr::null(),
                            )
                        };
                        if ok == 0 || count == 0 {
                            break;
                        }
                        let mut wide = Vec::with_capacity(count as usize + 1);
                        if let Some(high) = high_surrogate.take() {
                            wide.push(high);
                        }
                        wide.extend_from_slice(&buffer[..count as usize]);
                        if wide.last().is_some_and(|ch| (0xd800..=0xdbff).contains(ch)) {
                            high_surrogate = wide.pop();
                        }
                        let bytes = String::from_utf16_lossy(&wide).into_bytes();
                        if !bytes.is_empty() && tx.send(bytes).is_err() {
                            break;
                        }
                    }
                }));
            }
        }
        let Some(terminal) = self.terminal.clone() else {
            return Ok(());
        };
        self.output_pending.extend(terminal.take_output());
        self.flush_output(false)?;
        if let Some(size @ [columns, rows]) = hypershell_backend_windows::console_viewport() {
            if size != self.size && terminal.resize(rows as u16, columns as u16).is_ok() {
                self.size = size;
            }
        }
        loop {
            if self.pending.is_empty() {
                let Some(bytes) = self.keys.as_ref().and_then(|rx| rx.try_recv().ok()) else {
                    break;
                };
                self.pending = bytes;
            }
            let ready = console_input_ready(&mut self.pending);
            if ready == 0 {
                // Prefer queued continuations, even if output backpressure
                // delayed this pump. Never block the output or resize paths.
                if let Some(next) = self.keys.as_ref().and_then(|rx| rx.try_recv().ok()) {
                    self.pending.extend(next);
                    continue;
                }
                let since = self.escape_since.get_or_insert_with(Instant::now);
                if since.elapsed() < Duration::from_millis(100) {
                    break;
                }
            }
            self.escape_since = None;
            let count = if ready == 0 { self.pending.len() } else { ready };
            match terminal.write_input(&self.pending[..count]) {
                Ok(0) => break,
                Ok(count) => {
                    self.pending.drain(..count);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn flush_output(&mut self, final_chunk: bool) -> io::Result<()> {
        // Windows Rust stdout uses WriteConsoleW. Retain incomplete UTF-8
        // sequences across arbitrary pipe reads.
        let count = match std::str::from_utf8(&self.output_pending) {
            Ok(_) => self.output_pending.len(),
            Err(error) if error.error_len().is_none() && !final_chunk => error.valid_up_to(),
            Err(_) => self.output_pending.len(),
        };
        self.output
            .write_all(String::from_utf8_lossy(&self.output_pending[..count]).as_bytes())?;
        self.output.flush()?;
        self.output_pending.drain(..count);
        Ok(())
    }
}

impl Drop for ConsoleTerminal {
    fn drop(&mut self) {
        use windows_sys::Win32::System::{Console::SetConsoleMode, IO::CancelSynchronousIo};
        self.stop.store(true, Ordering::Release);
        self.keys.take();
        if let Some(reader) = self.reader.take() {
            use std::os::windows::io::AsRawHandle;
            let deadline = std::time::Instant::now() + Duration::from_millis(100);
            while !reader.is_finished() && std::time::Instant::now() < deadline {
                unsafe {
                    CancelSynchronousIo(reader.as_raw_handle());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if reader.is_finished() {
                let _ = reader.join();
            }
        }
        if !self.completed && self.terminal.is_some() {
            // A killed TUI may have left the cursor hidden or an alternate
            // screen / mouse reporting active. Restore the caller display.
            let _ = self.output.write_all(b"\x1b[0m\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[?25h");
            let _ = self.output.flush();
        }
        unsafe {
            SetConsoleMode(self.input_handle as _, self.input_mode);
            SetConsoleMode(self.output.as_raw_handle(), self.output_mode);
        }
    }
}

#[cfg(test)]
mod terminal_input_tests {
    use super::{console_input_ready, WIN32_ESCAPE};

    #[test]
    fn mouse_reports_survive_every_read_boundary() {
        for report in ["[<35;76;21m", "[<0;51;17M", "[<64;57;15M"] {
            for escape in [b"\x1b".as_slice(), WIN32_ESCAPE] {
                let packet = [escape, report.as_bytes()].concat();
                for split in 1..packet.len() {
                    let mut input = [b"hello".as_slice(), &packet[..split]].concat();
                    assert_eq!(console_input_ready(&mut input), 5);
                    input.drain(..5);
                    input.extend(&packet[split..]);
                    assert_eq!(console_input_ready(&mut input), input.len());
                    assert_eq!(input, format!("\x1b{report}").as_bytes());
                }
            }
        }
    }

    fn encode_synthetic(bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .map(|b| format!("\x1b[0;0;{b};1;0;1_"))
            .collect::<String>()
            .into_bytes()
    }

    #[test]
    fn fully_wrapped_mouse_report_survives_every_read_boundary() {
        for report in [b"\x1b[<35;76;21m".as_slice(), b"\x1b[<0;51;17M", b"\x1b[<64;57;15M"] {
            let packet = encode_synthetic(report);
            for split in 1..packet.len() {
                let mut input = [b"before".as_slice(), &packet[..split]].concat();
                assert_eq!(console_input_ready(&mut input), 6);
                input.drain(..6);
                input.extend_from_slice(&packet[split..]);
                input.extend_from_slice(b"after");
                assert_eq!(console_input_ready(&mut input), input.len());
                assert_eq!(input, [report, b"after"].concat());
            }
        }
    }

    #[test]
    fn consecutive_wrapped_reports_preserve_interleaved_keys() {
        let key = b"\x1b[65;30;97;1;0;1_";
        let first = b"\x1b[<35;78;20m";
        let second = b"\x1b[<0;51;17M";
        let mut input = [
            key.as_slice(),
            encode_synthetic(first).as_slice(),
            encode_synthetic(second).as_slice(),
            key.as_slice(),
        ]
        .concat();
        assert_eq!(console_input_ready(&mut input), input.len());
        assert_eq!(input, [key.as_slice(), first, second, key].concat());
    }

    #[test]
    fn paste_boundaries_survive_every_read_boundary() {
        for marker in [b"[200~", b"[201~"] {
            let raw = [b"\x1b".as_slice(), marker].concat();
            let key_pair = [WIN32_ESCAPE, marker].concat();
            let wrapped = encode_synthetic(&raw);
            for packet in [&raw, &key_pair, &wrapped] {
                for split in 1..packet.len() {
                    let mut input = [b"hello".as_slice(), &packet[..split]].concat();
                    assert_eq!(console_input_ready(&mut input), 5);
                    input.drain(..5);
                    input.extend(&packet[split..]);
                    input.extend(" hello 你好 🌞 ".as_bytes());
                    assert_eq!(console_input_ready(&mut input), input.len());
                    assert_eq!(input, [raw.as_slice(), " hello 你好 🌞 ".as_bytes()].concat());
                }
            }
        }
    }

    #[test]
    fn wrapped_paste_does_not_change_text_or_function_keys() {
        let begin = b"\x1b[200~";
        let end = b"\x1b[201~";
        let contents = "[200~ [201~ 你好 🌞".as_bytes();
        let function = [WIN32_ESCAPE, b"[20~"].concat();
        let mut input = [
            encode_synthetic(begin).as_slice(),
            contents,
            encode_synthetic(end).as_slice(),
            &function,
        ]
        .concat();
        assert_eq!(console_input_ready(&mut input), input.len());
        assert_eq!(input, [begin.as_slice(), contents, end, &function].concat());
    }

    #[test]
    fn unrelated_win32_input_is_preserved() {
        let real_key = b"\x1b[65;30;97;1;0;1_";
        for data in [
            real_key.to_vec(),
            encode_synthetic(b"\x1b[A"),
            encode_synthetic(b"\x1b[<35;76m"),
            encode_synthetic(b"[<35;76;21m"),
            [encode_synthetic(b"\x1b"), real_key.to_vec(), encode_synthetic(b"[<35;76;21m")].concat(),
        ] {
            let mut pending = data.clone();
            assert_eq!(console_input_ready(&mut pending), data.len());
            assert_eq!(pending, data);
        }
    }

    #[test]
    fn unrelated_keys_and_literal_coordinates_pass_through() {
        for text in ["abc", "[<35;76;21m", "\x1b[A", "\x1b[200~", "[<123x", "[<1;2m", "[<中文"] {
            let mut bytes = [WIN32_ESCAPE, text.as_bytes()].concat();
            let original = bytes.clone();
            if text == "[<35;76;21m" {
                bytes = text.as_bytes().to_vec();
                assert_eq!(console_input_ready(&mut bytes), bytes.len());
                assert_eq!(bytes, text.as_bytes());
                continue;
            }
            assert_eq!(console_input_ready(&mut bytes), bytes.len());
            assert_eq!(bytes, original);
        }
    }
}
