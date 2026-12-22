//! Windows foreground execution through the shared runtime.

use crate::{audit::Audit, platform, profile, run_diagnostics};
use hypershell_core::execution::{
    ExecutionBackend, ExecutionError, JobHandle, JobSpec, TerminationReason,
};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
    path::Path,
    process::ExitCode,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_INVALID_HANDLE,
    Globalization::{MultiByteToWideChar, CP_OEMCP},
    Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE},
    System::Console::{GetConsoleMode, SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT},
    System::Pipes::PeekNamedPipe,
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

fn write_workload_output(mut output: impl Write + AsRawHandle, bytes: &[u8]) -> io::Result<()> {
    let mut mode = 0;
    // SAFETY: the stream supplies the handle and mode is a writable DWORD.
    let console = unsafe { GetConsoleMode(output.as_raw_handle(), &mut mode) } != 0;
    if console && std::str::from_utf8(bytes).is_err() {
        // MXC workloads write to pipes without the parent console. Legacy tools such
        // as cmd.exe can use the system OEM code page for this output.
        let text = decode_legacy_output(bytes, CP_OEMCP)?;
        output.write_all(text.as_bytes())?;
    } else {
        output.write_all(bytes)?;
    }
    output.flush()
}

fn is_pipe(stream: &impl AsRawHandle) -> bool {
    // SAFETY: the borrowed stream owns the handle for this call.
    unsafe { GetFileType(stream.as_raw_handle()) == FILE_TYPE_PIPE }
}

fn launcher_disconnected() -> bool {
    // A service launcher can hold an otherwise unused stdin pipe open as
    // its lifetime signal. This is never forwarded to the payload.
    let stdin = io::stdin();
    let mut available = 0;
    // SAFETY: stdin is live and available points to a writable DWORD.
    unsafe {
        PeekNamedPipe(
            stdin.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        ) == 0
            || available != 0
    }
}

fn publish_ready(handle: &JobHandle) -> io::Result<bool> {
    let Some(line) = handle.take_ready_stdout_line() else {
        return Ok(false);
    };
    let pid = handle
        .pid()
        .ok_or_else(|| io::Error::other("missing Legacy payload PID"))?;
    // Keep stdout compatible with the payload's one-line protocol. The PID
    // comes from the authenticated broker, independent of the payload JSON.
    writeln!(io::stderr().lock(), "hypershell: ready-pid={pid}")?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&line)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(true)
}

pub fn run(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    stdin: bool,
    ready_stdout_line: bool,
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
    if ready_stdout_line && stdin {
        eprintln!("hypershell: --ready-stdout-line cannot be combined with --stdin");
        return Ok(ExitCode::from(2));
    }
    if ready_stdout_line && !is_pipe(&io::stdout()) {
        eprintln!("hypershell: --ready-stdout-line requires a private stdout pipe");
        return Ok(ExitCode::from(2));
    }
    let watch_launcher = ready_stdout_line && is_pipe(&io::stdin());
    let mut job = JobSpec::new(Arc::new(snapshot), argv);
    job.timeout = options.timeout_ms.map(Duration::from_millis);
    job.max_output_bytes = options.max_output_bytes;
    job.ready_stdout_line = ready_stdout_line;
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
    let mut audit = Audit::new(audit_log)?;
    let (runtime, _, probe) = platform::runtime_for(&job.snapshot)?;
    let result = (|| {
        let prepared = match runtime.prepare(&job) {
            Ok(prepared) => prepared,
            Err(error) => {
                audit.policy("run", &job.snapshot, &probe, None, Some(&error.to_string()))?;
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
        let handle = runtime.execute(prepared).map_err(io::Error::other)?;
        let mut cancellation_requested = false;
        let mut ready_written = false;
        let result = loop {
            if ready_stdout_line && !ready_written && !cancellation_requested {
                ready_written = publish_ready(&handle)?;
            }
            if !cancellation_requested
                && (interrupted_signal() != 0 || (watch_launcher && launcher_disconnected()))
            {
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
        if ready_stdout_line && !ready_written && !cancellation_requested {
            ready_written = publish_ready(&handle)?;
        }
        audit.exited(&job.snapshot, &result)?;
        if ready_stdout_line && !ready_written {
            eprintln!("hypershell: payload exited before publishing a ready line");
            run_diagnostics::write_termination(&mut io::stderr().lock(), &result)?;
            return Ok(ExitCode::from(if cancellation_requested {
                130
            } else if result.exit_code == 0 {
                125
            } else {
                cli_exit_status(result.exit_code)
            }));
        }
        if !ready_stdout_line {
            write_workload_output(io::stdout().lock(), &result.stdout)?;
            write_workload_output(io::stderr().lock(), &result.stderr)?;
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
    use super::decode_legacy_output;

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
