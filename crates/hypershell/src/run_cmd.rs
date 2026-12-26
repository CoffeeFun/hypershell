//! One-shot CLI execution through the same Runtime used by other clients.
//!
//! Captured jobs replay bounded output after cleanup.

use std::{
    error::Error,
    ffi::{OsStr, OsString},
    fmt,
    io::{self, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use hypershell_core::{
    audit::{AuditEvent, AuditSink, Context},
    backend::{BackendProbe, JobTerminal},
    execution::{ExecutionBackend, ExecutionError, JobHandle, JobSpec, Runtime, TerminationReason},
};

use crate::{
    audit::{Audit, AuditMode},
    profile, run_diagnostics,
};

const WAIT_SLICE: Duration = Duration::from_millis(50);
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);
static PENDING_SIGNALS: AtomicU32 = AtomicU32::new(0);
static FORWARDING: AtomicBool = AtomicBool::new(false);

const INTERRUPT: u32 = 1;
const TERMINATE: u32 = 2;
const RESIZE: u32 = 4;
const HANGUP: u32 = 8;
use crate::cli_control::{forward_signal, SIGNAL_GRACE};

#[derive(Debug)]
struct OutputCancelled;

impl fmt::Display for OutputCancelled {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("CLI output cancelled by signal")
    }
}

impl Error for OutputCancelled {}

pub(crate) fn check_cancelled() -> io::Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) == 0 {
        Ok(())
    } else {
        // `write_all` retries ErrorKind::Interrupted indefinitely. A distinct
        // error carries cancellation through it without losing the signal.
        Err(io::Error::other(OutputCancelled))
    }
}

pub(crate) fn is_cancelled(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<OutputCancelled>())
}

/// Unbuffered output which can leave a full pipe/socket on cancellation.
///
/// O_NONBLOCK belongs to an open file description. Changing the inherited
/// stdio flags with fcntl would also change the shell's shared description, so
/// pipes and devices are reopened independently and verified before use.
pub(crate) struct InterruptibleWriter {
    fd: RawFd,
    _reopened: Option<OwnedFd>,
    socket: bool,
    replay_after_signal: bool,
}

impl InterruptibleWriter {
    pub(crate) fn new(fd: RawFd) -> io::Result<Self> {
        check_cancelled()?;
        // Reopening procfd must not upgrade a read-only or O_PATH capability
        // which the caller happened to assign to stdout/stderr.
        // SAFETY: F_GETFL observes flags without changing the shared OFD.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_ACCMODE == libc::O_RDONLY || crate::platform::is_path_descriptor(flags) {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        let original = fd_stat(fd)?;
        let kind = original.st_mode & libc::S_IFMT;
        let reopen = crate::platform::stdio_reopen_path(fd)
            .filter(|_| matches!(kind, libc::S_IFIFO | libc::S_IFCHR));
        if let Some(path) = reopen {
            // SAFETY: path is NUL-terminated and open needs no creation mode.
            // Following this procfd link is intentional; identity is checked.
            let reopened = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
                )
            };
            if reopened < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: open returned a new descriptor owned only by this writer.
            let mut reopened = unsafe { OwnedFd::from_raw_fd(reopened) };
            if reopened.as_raw_fd() < 3 {
                // Preserve closed stdio holes, including a closed stdin.
                // SAFETY: the source is live and duplication creates ownership.
                let duplicated =
                    unsafe { libc::fcntl(reopened.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                if duplicated < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: fcntl returned a fresh owned descriptor; assignment
                // closes the temporary descriptor which filled a stdio hole.
                reopened = unsafe { OwnedFd::from_raw_fd(duplicated) };
            }
            let actual = fd_stat(reopened.as_raw_fd())?;
            if (original.st_dev, original.st_ino, kind, original.st_rdev)
                != (
                    actual.st_dev,
                    actual.st_ino,
                    actual.st_mode & libc::S_IFMT,
                    actual.st_rdev,
                )
            {
                return Err(io::Error::other(
                    "stdio identity changed while reopening output",
                ));
            }
            Ok(Self {
                fd: reopened.as_raw_fd(),
                _reopened: Some(reopened),
                socket: false,
                replay_after_signal: false,
            })
        } else if matches!(
            kind,
            libc::S_IFSOCK | libc::S_IFREG | libc::S_IFBLK | libc::S_IFIFO | libc::S_IFCHR
        ) {
            Ok(Self {
                fd,
                _reopened: None,
                socket: kind == libc::S_IFSOCK,
                replay_after_signal: false,
            })
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported CLI output descriptor",
            ))
        }
    }

    pub(crate) fn allow_signal_replay(&mut self) {
        self.replay_after_signal = true;
    }

    fn check_cancelled(&self) -> io::Result<()> {
        if !self.replay_after_signal {
            check_cancelled()?;
        }
        Ok(())
    }

    fn wait_writable(&self) -> io::Result<()> {
        loop {
            // A completed job may replay its signal-handler output into a
            // writable sink, but cancellation still breaks backpressure.
            check_cancelled()?;
            self.check_cancelled()?;
            let mut descriptor = libc::pollfd {
                fd: self.fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: descriptor is one live pollfd with valid writable storage.
            let ready = unsafe { libc::poll(&mut descriptor, 1, WAIT_SLICE.as_millis() as i32) };
            if ready > 0 {
                if descriptor.revents & libc::POLLNVAL != 0 {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                return Ok(());
            }
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    pub(crate) fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check_cancelled()?;
        let bytes = &bytes[..bytes.len().min(16 * 1024)];
        // SAFETY: fd stays live and bytes is a readable borrowed slice.
        let written = unsafe {
            if self.socket {
                libc::send(
                    self.fd,
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            } else {
                libc::write(self.fd, bytes.as_ptr().cast(), bytes.len())
            }
        };
        if written < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(written as usize)
        }
    }
}

impl Write for InterruptibleWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            match self.try_write(bytes) {
                Ok(written) => return Ok(written),
                Err(error) => match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => self.wait_writable()?,
                    _ => return Err(error),
                },
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_cancelled()
    }
}

pub(crate) fn fd_stat(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fd is an observed stdio descriptor and stat is writable storage.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the complete object.
    Ok(unsafe { stat.assume_init() })
}

// Signal context only records the first request. Allocation, Runtime access,
// signalling the job and waiting for cleanup all happen on the main thread.
extern "C" fn interrupted(signal: libc::c_int) {
    let bit = match signal {
        libc::SIGINT => INTERRUPT,
        libc::SIGTERM => TERMINATE,
        libc::SIGWINCH => RESIZE,
        libc::SIGHUP => HANGUP,
        _ => return,
    };
    PENDING_SIGNALS.fetch_or(bit, Ordering::SeqCst);
    if signal != libc::SIGWINCH && !FORWARDING.load(Ordering::SeqCst) {
        let _ = INTERRUPTED.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
    }
}

pub(crate) struct SignalHandlers {
    interrupt: libc::sigaction,
    terminate: libc::sigaction,
    resize: libc::sigaction,
    hangup: libc::sigaction,
    restored: bool,
}

impl SignalHandlers {
    pub(crate) fn install() -> io::Result<Self> {
        INTERRUPTED.store(0, Ordering::Relaxed);
        PENDING_SIGNALS.store(0, Ordering::Relaxed);
        FORWARDING.store(false, Ordering::Relaxed);
        // SAFETY: a zeroed sigaction has no live resources. sigemptyset below
        // initializes its platform-specific mask before it is passed to libc.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = interrupted as *const () as usize;
        // SAFETY: action owns a writable signal-set object.
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut interrupt = std::mem::MaybeUninit::uninit();
        // SAFETY: the action and old-action storage are valid, and the handler
        // is process-lifetime code using only a lock-free atomic.
        if unsafe { libc::sigaction(libc::SIGINT, &action, interrupt.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful sigaction initialized the old action.
        let interrupt = unsafe { interrupt.assume_init() };
        let mut terminate = std::mem::MaybeUninit::uninit();
        // SAFETY: as above, for the second cancellation signal.
        if unsafe { libc::sigaction(libc::SIGTERM, &action, terminate.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: restore the valid old action if installation was partial.
            unsafe { libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut()) };
            return Err(error);
        }
        // SAFETY: successful sigaction initialized the old action.
        let terminate = unsafe { terminate.assume_init() };
        let mut resize = std::mem::MaybeUninit::uninit();
        // SAFETY: as above, preserving the original resize action too.
        if unsafe { libc::sigaction(libc::SIGWINCH, &action, resize.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: roll back both successfully installed actions.
            unsafe {
                libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &terminate, std::ptr::null_mut());
            }
            return Err(error);
        }
        // SAFETY: successful sigaction initialized resize.
        let resize = unsafe { resize.assume_init() };
        let mut hangup = std::mem::MaybeUninit::uninit();
        // SAFETY: as above; terminal loss must pass through Runtime cleanup.
        if unsafe { libc::sigaction(libc::SIGHUP, &action, hangup.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: restore all successfully installed original actions.
            unsafe {
                libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &terminate, std::ptr::null_mut());
                libc::sigaction(libc::SIGWINCH, &resize, std::ptr::null_mut());
            }
            return Err(error);
        }
        Ok(Self {
            interrupt,
            terminate,
            // SAFETY: successful sigaction initialized the old action.
            resize,
            // SAFETY: successful sigaction initialized hangup.
            hangup: unsafe { hangup.assume_init() },
            restored: false,
        })
    }

    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if self.restored {
            return Ok(());
        }
        // All restores are attempted even if an earlier one fails. No Runtime
        // threads or payload processes remain at the explicit restore point.
        // SAFETY: both old actions were initialized by successful sigaction.
        let interrupt =
            unsafe { libc::sigaction(libc::SIGINT, &self.interrupt, std::ptr::null_mut()) };
        let first_error = (interrupt < 0).then(io::Error::last_os_error);
        // SAFETY: as above, for SIGTERM.
        let terminate =
            unsafe { libc::sigaction(libc::SIGTERM, &self.terminate, std::ptr::null_mut()) };
        let second_error = (terminate < 0).then(io::Error::last_os_error);
        // SAFETY: resize is the initialized original action.
        let resize = unsafe { libc::sigaction(libc::SIGWINCH, &self.resize, std::ptr::null_mut()) };
        let third_error = (resize < 0).then(io::Error::last_os_error);
        // SAFETY: hangup is the initialized original action.
        let hangup = unsafe { libc::sigaction(libc::SIGHUP, &self.hangup, std::ptr::null_mut()) };
        let fourth_error = (hangup < 0).then(io::Error::last_os_error);
        self.restored = interrupt == 0 && terminate == 0 && resize == 0 && hangup == 0;
        match first_error
            .or(second_error)
            .or(third_error)
            .or(fourth_error)
        {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl Drop for SignalHandlers {
    fn drop(&mut self) {
        let _ = self.restore();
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
    // Install before probe/Runtime creates any worker threads. The handler
    // remains live until explicit Runtime shutdown has completed on all paths.
    let mut signals = SignalHandlers::install()?;
    let mut error_output = match InterruptibleWriter::new(libc::STDERR_FILENO) {
        Ok(output) => output,
        Err(error) => {
            let code = if is_cancelled(&error) {
                interrupt_status().unwrap_or(exit_status(125))
            } else {
                exit_status(125)
            };
            return match signals.restore() {
                Ok(()) => Ok(code),
                Err(_) => Ok(exit_status(125)),
            };
        }
    };
    let result = InterruptibleWriter::new(libc::STDOUT_FILENO).and_then(|mut output| {
        run_inner(
            selector,
            options,
            cwd,
            stdin,
            workspace_defaulted,
            argv,
            &mut output,
            &mut error_output,
            audit_log,
        )
    });
    let code = match result {
        Ok(code) => code,
        Err(error) if is_cancelled(&error) => interrupt_status().unwrap_or(exit_status(125)),
        Err(error) => {
            // Preserve real infrastructure failure even if cancellation arrives
            // while reporting it. Do not send this error back to main's ordinary
            // buffered stderr, which could block again after our handler ends.
            let _ = writeln!(error_output, "hypershell: sandbox failure: {error}");
            exit_status(125)
        }
    };
    if signals.restore().is_err() {
        return Ok(exit_status(125));
    }
    Ok(code)
}

fn run_inner(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    stdin: bool,
    workspace_defaulted: bool,
    argv: Vec<OsString>,
    output: &mut InterruptibleWriter,
    error_output: &mut InterruptibleWriter,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    let snapshot = match profile::prepare(selector, options, true, cwd) {
        Ok(snapshot) => snapshot,
        Err(profile::Error::Io(error)) => return Err(error),
        Err(profile::Error::Rejected(error)) => {
            // When the workspace came from the current-directory default,
            // the directory the rejection names was never typed by the
            // user: say where it came from and how to override it.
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
            writeln!(error_output, "hypershell: profile rejected: {error}{hint}")?;
            return Ok(exit_status(126));
        }
    };
    let audit = Audit::for_policy(
        &snapshot,
        audit_log,
        AuditMode::Run {
            no_notify: options.no_seccomp_notify,
        },
    )?;
    // Compatibility warnings apply to the selected policy even when prepare
    // later refuses an unsupported feature, such as an interactive profile.
    {
        for warning in profile::warnings(snapshot.profile_name()) {
            writeln!(error_output, "hypershell: WARNING: {warning}")?;
        }
        error_output.flush()?;
    }
    if let Some(status) = interrupt_status() {
        return Ok(status);
    }
    // An interactive terminal expects a TUI-capable payload console: the
    // backend gives the job a PTY as its controlling terminal and this
    // frontend forwards keyboard input and mirrors output while it runs.
    // Pipes and files keep managed capture, and a declared output limit
    // forces capture regardless — see the launcher.
    let interactive = unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1
            && libc::isatty(libc::STDOUT_FILENO) == 1
            && libc::isatty(libc::STDERR_FILENO) == 1
    };
    // Fail closed before touching stdin: read_bounded_stdin would block on a
    // tty waiting for EOF, and the PTY branch ignores pre-read stdin bytes
    // (the payload's fd 0 is the PTY slave) — a silently dropped payload.
    if stdin && interactive {
        writeln!(
            error_output,
            "hypershell: --stdin cannot be combined with an interactive terminal session"
        )?;
        return Ok(exit_status(126));
    }
    let stdin = if stdin {
        Some(read_bounded_stdin()?)
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let runtime = crate::platform::runtime_with_observer(&snapshot, audit.denial_observer())?;
    #[cfg(not(target_os = "linux"))]
    let runtime = crate::platform::runtime_for(&snapshot)?;
    let (runtime, _, observation) = runtime;
    if let Some(status) = interrupt_status() {
        return Ok(status);
    }
    let mut job = JobSpec::new(Arc::new(snapshot), argv);
    job.timeout = options.timeout_ms.map(Duration::from_millis);
    job.resources = options.resources;
    job.max_output_bytes = options.max_output_bytes;
    job.stdin = stdin;
    job.interactive_stdio = interactive;
    let result = run_job(
        &runtime,
        job,
        interactive,
        output,
        error_output,
        audit,
        &observation,
    );
    runtime.shutdown().map_err(io::Error::other)?;
    result
}

fn run_job(
    runtime: &Runtime,
    job: JobSpec,
    interactive: bool,
    output: &mut InterruptibleWriter,
    error_output: &mut InterruptibleWriter,
    mut audit: Audit,
    observation: &BackendProbe,
) -> io::Result<ExitCode> {
    let prepared = match runtime.prepare(&job) {
        Ok(prepared) => prepared,
        Err(error) => {
            audit.policy("run", &job.snapshot, observation, None, Some(&error))?;
            return execution_failure(error_output, &error);
        }
    };
    if let Err(error) = audit.policy(
        "run",
        &job.snapshot,
        observation,
        Some((
            prepared.enforcement_report(),
            prepared.policy_hash(),
            prepared.id(),
            prepared.expansion(),
        )),
        None,
    ) {
        // Invalid audit metadata must prevent exec, while explicit discard
        // keeps failed lease cleanup observable instead of relying on Drop.
        prepared.discard().map_err(io::Error::other)?;
        return Err(error);
    }
    for warning in job.snapshot.fs().missing_deny_warnings() {
        if let Err(error) = writeln!(error_output, "hypershell: WARNING: {warning}") {
            prepared.discard().map_err(io::Error::other)?;
            return Err(error);
        }
    }
    if let Some(status) = interrupt_status() {
        prepared.discard().map_err(io::Error::other)?;
        return Ok(status);
    }
    let policy_hash = prepared.policy_hash().to_owned();
    let resource_setup = prepared.enforcement_report().resource_setup_after_exec();
    let mut forwarding = ForwardingGuard::new();
    let timeout = prepared.effective_timeout();
    let handle = match runtime.execute(prepared) {
        Ok(handle) => handle,
        Err(error) => return execution_failure(error_output, &error),
    };
    let mut deadline = None;
    let mut cancellation_requested = false;
    let mut terminal_error = None;
    let mut started = false;
    let mut terminal_io = if interactive {
        TerminalIo::start()
    } else {
        TerminalIo::default()
    };
    let result = loop {
        // started_pid is published only after the successful exec handshake.
        // JobResult.pid alone is insufficient: setup failures also have a PID.
        if !started {
            if let Some(pid) = handle.pid() {
                audit.record(
                    Context::policy("run", &job.snapshot)
                        .with_policy_hash(&policy_hash)
                        .with_job(handle.id(), Some(pid))
                        .with_resource_setup(resource_setup.as_ref()),
                    AuditEvent::SandboxStarted,
                )?;
                started = true;
            }
        }
        // Pump unconditionally: the pump itself attaches the terminal handle
        // once the worker publishes it (is_live gates nothing here — gating
        // on it would never let the first attach happen).
        if interactive && terminal_error.is_none() {
            if let Err(error) = terminal_io.pump(&handle, output) {
                // A closed outer TTY can fail the mirror while the shell is
                // still reacting to HUP. Finish cleanup and the exit audit.
                terminal_error = Some(error);
                deadline.get_or_insert_with(|| Instant::now() + SIGNAL_GRACE);
            }
        }
        let pending = PENDING_SIGNALS.swap(0, Ordering::Relaxed);
        for (bit, signal) in [
            (INTERRUPT, libc::SIGINT),
            (TERMINATE, libc::SIGTERM),
            (RESIZE, libc::SIGWINCH),
            (HANGUP, libc::SIGHUP),
        ] {
            if pending & bit == 0 {
                continue;
            }
            forward_signal(
                &handle,
                if signal == libc::SIGHUP {
                    libc::SIGTERM
                } else {
                    signal
                },
            )?;
            if signal != libc::SIGWINCH {
                forwarding.exit_signal.get_or_insert(signal);
                deadline.get_or_insert_with(|| Instant::now() + SIGNAL_GRACE);
            }
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) && !cancellation_requested {
            runtime
                .terminate(handle.id(), TerminationReason::Killed)
                .map_err(io::Error::other)?;
            cancellation_requested = true;
        }
        match runtime.wait(&handle, WAIT_SLICE) {
            Ok(result) => {
                if !started {
                    if let Some(pid) = handle.pid() {
                        audit.record(
                            Context::policy("run", &job.snapshot)
                                .with_policy_hash(&policy_hash)
                                .with_job(handle.id(), Some(pid))
                                .with_resource_setup(resource_setup.as_ref()),
                            AuditEvent::SandboxStarted,
                        )?;
                    }
                }
                break result;
            }
            Err(ExecutionError::WaitTimeout) => {}
            Err(error) => return execution_failure(error_output, &error),
        }
    };
    forwarding.finish();
    output.allow_signal_replay();
    error_output.allow_signal_replay();
    audit.exited(&job.snapshot, &result, timeout)?;
    if let Some(error) = terminal_error {
        return interrupt_status().ok_or(error);
    }
    if result.enforcement_installed {
        if let Some(warnings) =
            result.enforcement.details["filesystem_devices"]["warnings"].as_array()
        {
            for warning in warnings.iter().filter_map(serde_json::Value::as_str) {
                writeln!(error_output, "hypershell: WARNING: {warning}")?;
            }
        }
    }
    // Terminal jobs stream their console live through the mirror; the
    // captured copy would duplicate every byte. A job that never attached a
    // terminal (PTY allocation refused, output limit declared) keeps the
    // captured end-of-job delivery.
    let stdout_result = if interactive && terminal_io.is_live() {
        terminal_io.finish();
        Ok(())
    } else {
        output
            .write_all(&result.stdout)
            .and_then(|()| output.flush())
    };
    let stderr_result = error_output
        .write_all(&result.stderr)
        .and_then(|()| error_output.flush());
    stdout_result?;
    stderr_result?;
    run_diagnostics::write_termination(error_output, &result)?;
    Ok(interrupt_status().unwrap_or_else(|| exit_status(result.exit_code)))
}

struct ForwardingGuard {
    exit_signal: Option<i32>,
    active: bool,
}

impl ForwardingGuard {
    fn new() -> Self {
        FORWARDING.store(true, Ordering::SeqCst);
        Self {
            exit_signal: None,
            active: true,
        }
    }

    fn finish(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        // The handler publishes its bit before observing FORWARDING. With this
        // order a concurrent request is caught either here or by INTERRUPTED;
        // none is lost between the last relay turn and restoring dispositions.
        FORWARDING.store(false, Ordering::SeqCst);
        let pending = PENDING_SIGNALS.swap(0, Ordering::SeqCst);
        for (bit, signal) in [
            (INTERRUPT, libc::SIGINT),
            (TERMINATE, libc::SIGTERM),
            (HANGUP, libc::SIGHUP),
        ] {
            if pending & bit != 0 {
                self.exit_signal.get_or_insert(signal);
            }
        }
        if let Some(signal) = self.exit_signal.take() {
            let _ = INTERRUPTED.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

impl Drop for ForwardingGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn execution_failure(
    output: &mut InterruptibleWriter,
    error: &ExecutionError,
) -> io::Result<ExitCode> {
    if let Err(write_error) = run_diagnostics::write_execution_failure(output, error) {
        if !is_cancelled(&write_error) || error.exit_code() != 125 {
            return Err(write_error);
        }
    }
    Ok(exit_status(error.exit_code()))
}

fn exit_status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(125))
}

fn interrupt_status() -> Option<ExitCode> {
    let signal = INTERRUPTED.load(Ordering::Relaxed);
    (signal != 0).then(|| exit_status(128 + signal))
}

pub(crate) fn interrupted_signal() -> i32 {
    INTERRUPTED.load(Ordering::Relaxed)
}

/// Read the CLI's own stdin to EOF, bounded by the protocol job limit: the
/// runtime materializes fd 0 from finite bytes and never streams.
fn read_bounded_stdin() -> io::Result<Vec<u8>> {
    use std::io::Read;
    const CAP: usize = hypershell_core::protocol::MAX_JOB_STDIN_BYTES;
    let mut stdin = io::stdin().lock();
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = match stdin.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            return Ok(data);
        }
        if data.len() + read > CAP {
            return Err(io::Error::other(format!(
                "stdin exceeds the {CAP} byte job limit"
            )));
        }
        data.extend_from_slice(&chunk[..read]);
    }
}

/// Caller-side half of an interactive terminal job. While the job runs the
/// caller's tty forwards keyboard bytes into the job's PTY, mirrored
/// output is written through, and the window size follows the caller's.
const PENDING_INPUT_CAP: usize = hypershell_core::protocol::MAX_JOB_STDIN_BYTES;

#[derive(Default)]
struct TerminalIo {
    handle: Option<std::sync::Arc<dyn JobTerminal>>,
    tty: Option<TtyGuard>,
    source: Option<StdinSource>,
    pending: Vec<u8>,
    window: (u16, u16),
}

impl TerminalIo {
    fn start() -> Self {
        Self {
            source: StdinSource::open(),
            ..Self::default()
        }
    }
    fn is_live(&self) -> bool {
        self.handle.is_some()
    }
    fn pump(&mut self, handle: &JobHandle, output: &mut InterruptibleWriter) -> io::Result<()> {
        if self.handle.is_none() {
            self.handle = handle.terminal();
            if self.handle.is_some() {
                // Only take over keys when input can reach a real job PTY.
                if self.source.is_some() {
                    self.tty = TtyGuard::claim(libc::STDIN_FILENO);
                }
                self.refresh_window();
            }
        }
        let Some(terminal) = self.handle.clone() else {
            return Ok(());
        };
        if let Some(source) = self.source.as_mut() {
            let mut chunk = [0u8; 4096];
            loop {
                // Bound the pending buffer: a scripted tty driver (expect,
                // pexpect) can push keys far faster than a non-reading
                // payload drains the PTY. Stop reading while full; the
                // producer sees pipe backpressure and forwarding resumes
                // once the payload consumes. Aligned with the protocol's
                // MAX_JOB_STDIN_BYTES job-side cap.
                if self.pending.len() >= PENDING_INPUT_CAP {
                    break;
                }
                match source.read(&mut chunk) {
                    Ok(0) => {
                        self.source = None;
                        break;
                    }
                    Ok(count) => {
                        self.pending.extend_from_slice(&chunk[..count]);
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::Interrupted =>
                    {
                        break;
                    }
                    Err(_) => {
                        // A closed or unusable caller stdin stops forwarding;
                        // the job keeps running on its terminal.
                        self.source = None;
                        break;
                    }
                }
            }
        }
        while !self.pending.is_empty() {
            match terminal.write_input(&self.pending) {
                Ok(0) => break,
                Ok(written) => {
                    let rest = self.pending.split_off(written);
                    self.pending = rest;
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        let mirrored = terminal.take_output();
        if !mirrored.is_empty() {
            output.write_all(&mirrored)?;
            output.flush()?;
        }
        self.refresh_window();
        Ok(())
    }
    fn finish(&mut self) {
        // The caller tty is restored by the guard's Drop.
        self.handle = None;
    }
    fn refresh_window(&mut self) {
        let Some(terminal) = self.handle.clone() else {
            return;
        };
        unsafe {
            let mut size: libc::winsize = std::mem::zeroed();
            if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0
                && size.ws_col > 0
                && size.ws_row > 0
                && (size.ws_row, size.ws_col) != self.window
            {
                self.window = (size.ws_row, size.ws_col);
                let _ = terminal.resize(size.ws_row, size.ws_col);
            }
        }
    }
}

/// Restore the caller's terminal after forwarding keys to the private PTY.
struct TtyGuard {
    fd: libc::c_int,
    saved: libc::termios,
}

impl TtyGuard {
    fn claim(fd: libc::c_int) -> Option<Self> {
        unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut saved) != 0 {
                return None;
            }
            let mut cbreak = saved;
            cbreak.c_lflag &= !(libc::ICANON | libc::ECHO);
            // Raw-key passthrough the payload expects: CR stays CR (ICRNL
            // would turn Enter into LF, which raw-mode TUIs do not bind as
            // submit), output stays byte-exact (OPOST/ONLCR would double
            // the CR of every mirrored TUI newline), and ^S/^Q reach the
            // payload instead of pausing the caller's tty. Let the private
            // foreground group handle Ctrl-C and Ctrl-Z, not the launcher.
            #[cfg(target_os = "linux")]
            {
                cbreak.c_cc[libc::VINTR] = libc::_POSIX_VDISABLE;
                cbreak.c_cc[libc::VSUSP] = libc::_POSIX_VDISABLE;
            }
            cbreak.c_iflag &= !(libc::ICRNL | libc::INLCR | libc::IGNCR | libc::IXON);
            cbreak.c_oflag &= !libc::OPOST;
            cbreak.c_cc[libc::VMIN as usize] = 1;
            cbreak.c_cc[libc::VTIME as usize] = 0;
            if libc::tcsetattr(fd, libc::TCSANOW, &cbreak) != 0 {
                return None;
            }
            Some(Self { fd, saved })
        }
    }
}

impl Drop for TtyGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.saved);
        }
    }
}

/// Independent nonblocking descriptor for the caller's stdin, so the shared
/// open file description is never switched into nonblocking mode.
struct StdinSource {
    fd: std::os::fd::OwnedFd,
}

impl StdinSource {
    fn open() -> Option<Self> {
        let path = crate::platform::stdio_reopen_path(libc::STDIN_FILENO)?;
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        if fd < 0 {
            return None;
        }
        Some(Self {
            fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
        })
    }
    fn read(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        let count =
            unsafe { libc::read(self.fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        if count < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(count as usize)
        }
    }
}
