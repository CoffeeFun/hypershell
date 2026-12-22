//! Controller-owned lifetime for an already-authorized Legacy workload.
//! This is an internal boundary. It does not accept task-supplied installer
//! identities, expose a broker endpoint, or make a backend advertise readiness.
#[cfg(test)]
use crate::legacy_launch::StdioPipes;
use crate::{
    job::Job,
    legacy_acl::{ExactTarget, PlannedAcl},
    legacy_identity,
    legacy_journal::FenceRecord,
    legacy_journal_dir::TrustedJournalDir,
    legacy_launch::{self, Launch, StartedProcess},
    legacy_network::RetainedFenceKeys,
    legacy_run_record::{RunRecord, TrustedRunJournal},
    legacy_token::{self, LegacyWritePolicy},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA},
    System::Pipes::PeekNamedPipe,
};

// The fixture exercises the original single-job guard against real account ACLs.
#[cfg(test)]
pub(crate) struct LegacyRunGuard<'a> {
    job: Job,
    lease: LegacyRunLease<'a>,
    start_attempted: bool,
}

#[cfg(test)]
pub(crate) struct RegisteredLegacyRun<'a> {
    pub(crate) guard: LegacyRunGuard<'a>,
    pub(crate) registration: crate::legacy_registration::RegisteredIntent,
}

#[cfg(test)]
impl RegisteredLegacyRun<'_> {
    pub(crate) fn capture(
        self,
        base: BorrowedHandle<'_>,
        environment: &[(std::ffi::OsString, std::ffi::OsString)],
        desktop: &std::ffi::OsStr,
        input: Vec<u8>,
        limits: CaptureLimits,
        on_start: impl FnOnce(u32) -> io::Result<()>,
        cancelled: impl FnMut() -> bool,
    ) -> io::Result<CapturedRun> {
        let token = self.guard.lease.token(base)?;
        let result = capture_job(
            &self.guard.job,
            token.as_handle(),
            self.registration.launch(environment, desktop),
            input,
            limits,
            on_start,
            cancelled,
            &mut false,
            false,
            |_| Ok(()),
        );
        self.guard.finish(REAP_BUDGET)?;
        result
    }
}

pub(crate) struct LegacyRunLease<'a> {
    journal: TrustedRunJournal<'a>,
    record: RunRecord,
    fence: RetainedFenceKeys,
    files: Option<Vec<ExactTarget>>,
    sid: [u8; 28],
    capability: [u32; 4],
}

/// Limits come from the broker's effective policy, never from the raw run
/// intent. Caps here also bound untrusted output before the transport sees it.
pub(crate) struct CaptureLimits {
    pub wall: Option<Duration>,
    pub stdout: usize,
    pub stderr: usize,
    pub combined: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CapturedExit {
    Exited(u32),
    Cancelled,
    Timeout,
    OutputLimit,
}

pub(crate) struct CapturedRun {
    pub pid: u32,
    pub status: CapturedExit,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn peer_closed(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA)
    )
}

/// The broker is the only reader of each host end. Limit each pump so a busy
/// stdout producer cannot starve stderr or prevent stop/disconnect checks.
fn collect_ready(
    reader: &mut File,
    output: &mut Vec<u8>,
    stream_limit: usize,
    combined_remaining: &mut usize,
) -> io::Result<bool> {
    let mut available = 0;
    // SAFETY: a live NT pipe and a valid pointer for the available byte count.
    if unsafe {
        PeekNamedPipe(
            reader.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        let error = io::Error::last_os_error();
        return if peer_closed(&error) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    if available == 0 {
        return Ok(false);
    }
    let mut buffer = [0; 8192];
    let next = (available as usize).min(buffer.len());
    let read = reader.read(&mut buffer[..next])?;
    let keep = read
        .min(stream_limit.saturating_sub(output.len()))
        .min(*combined_remaining);
    output.extend_from_slice(&buffer[..keep]);
    *combined_remaining -= keep;
    Ok(keep < read)
}

const READY_BUDGET: Duration = Duration::from_secs(30);

fn take_ready_line(output: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    let Some(end) = output.iter().position(|&byte| byte == b'\n') else {
        if output.strip_suffix(b"\r").unwrap_or(output).len()
            > crate::legacy_run_request::MAX_READY_LINE
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Legacy ready line exceeds its limit",
            ));
        }
        return Ok(None);
    };
    let mut line = output.drain(..=end).collect::<Vec<_>>();
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() || line.len() > crate::legacy_run_request::MAX_READY_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Legacy ready line is empty or too long",
        ));
    }
    Ok(Some(line))
}

fn trim_tail(output: &mut Vec<u8>, limit: usize) {
    if output.len() > limit {
        output.drain(..output.len() - limit);
    }
}

// One bounded read per stream per turn. An always-busy producer must not
// prevent a cancellation check. Report progress even when the tail is full.
fn drain_tail(reader: &mut File, output: &mut Vec<u8>, limit: usize) -> io::Result<bool> {
    let mut remaining = usize::MAX;
    collect_ready(reader, output, usize::MAX, &mut remaining)?;
    trim_tail(output, limit);
    Ok(remaining != usize::MAX)
}

// Capture owns the task's pipes. The caller confirms reap before the final drain.
fn capture_process(
    child: &StartedProcess,
    host: legacy_launch::HostStdio,
    start: Instant,
    input: Vec<u8>,
    limits: CaptureLimits,
    mut cancelled: impl FnMut() -> bool,
    reap: impl FnOnce() -> io::Result<()>,
    want_ready: bool,
    mut on_ready: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<CapturedRun> {
    let legacy_launch::HostStdio {
        mut stdin,
        mut stdout,
        mut stderr,
    } = host;
    let writer = thread::Builder::new()
        .name("legacy-stdin".into())
        .spawn(move || match stdin.write_all(&input) {
            Err(error) if peer_closed(&error) => Ok(()),
            result => result,
        });
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut remaining = limits.combined;
    let mut ready_done = !want_ready;
    let capture: io::Result<CapturedExit> = (|| {
        writer
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
        loop {
            if cancelled() {
                return Ok(CapturedExit::Cancelled);
            }
            if limits.wall.is_some_and(|wall| start.elapsed() >= wall) {
                return Ok(CapturedExit::Timeout);
            }
            if want_ready && !ready_done && start.elapsed() >= READY_BUDGET {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Legacy ready line timed out",
                ));
            }
            if ready_done && want_ready {
                drain_tail(&mut stdout, &mut out, limits.stdout)?;
                drain_tail(&mut stderr, &mut err, limits.stderr)?;
            } else if collect_ready(&mut stdout, &mut out, limits.stdout, &mut remaining)?
                | collect_ready(&mut stderr, &mut err, limits.stderr, &mut remaining)?
            {
                return Ok(CapturedExit::OutputLimit);
            }
            if !ready_done {
                if let Some(line) = take_ready_line(&mut out)? {
                    on_ready(&line)?;
                    ready_done = true;
                }
            }
            if let Some(code) = child.wait(Duration::ZERO)? {
                // Reap descendants immediately; an inherited writer can
                // otherwise keep the pipe alive indefinitely.
                return Ok(CapturedExit::Exited(code));
            }
            thread::sleep(Duration::from_millis(4));
        }
    })();
    reap()?;
    let mut status = capture?;
    if matches!(status, CapturedExit::Exited(_)) {
        // After confirmed reap there are no more producers. Drain only
        // the residual buffered bytes without a blocking read.
        loop {
            let lengths = (out.len(), err.len());
            if ready_done && want_ready {
                let progress = drain_tail(&mut stdout, &mut out, limits.stdout)?
                    | drain_tail(&mut stderr, &mut err, limits.stderr)?;
                if !progress {
                    break;
                }
                continue;
            } else if collect_ready(&mut stdout, &mut out, limits.stdout, &mut remaining)?
                | collect_ready(&mut stderr, &mut err, limits.stderr, &mut remaining)?
            {
                status = CapturedExit::OutputLimit;
                break;
            }
            if !ready_done {
                if let Some(line) = take_ready_line(&mut out)? {
                    on_ready(&line)?;
                    ready_done = true;
                }
            }
            if lengths == (out.len(), err.len()) {
                break;
            }
        }
    }
    if let (true, false, CapturedExit::Exited(code)) = (want_ready, ready_done, &status) {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "Legacy payload exited before publishing a ready line (exit {code}, {})",
                startup_failure(&err)
            ),
        ));
    }
    if let Ok(writer) = writer {
        // Normally reaping closes every reader and the writer exits.
        // Never hold a privileged service indefinitely on an I/O thread.
        let start = Instant::now();
        while !writer.is_finished() && start.elapsed() < Duration::from_millis(250) {
            thread::sleep(Duration::from_millis(2));
        }
        if !writer.is_finished() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Legacy stdin did not close after reap",
            ));
        }
        writer
            .join()
            .map_err(|_| io::Error::other("Legacy stdin worker failed"))??;
    }
    if want_ready {
        if !ready_done {
            // A partial handshake can contain a secret even without a newline.
            out.clear();
            err.clear();
        }
        trim_tail(&mut err, limits.combined.min(limits.stderr));
        trim_tail(
            &mut out,
            limits.combined.saturating_sub(err.len()).min(limits.stdout),
        );
    }
    Ok(CapturedRun {
        pid: child.id(),
        status,
        stdout: out,
        stderr: err,
    })
}

// A partial handshake or a child diagnostic can contain secrets. Only
// communicate fixed labels and the process exit status to the caller.
fn startup_failure(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    let last = text.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("");
    let labels = [
        "os error 5)", "os error 2)", "os error 3)", "os error 32)", "os error 10013)",
        "directory", "config", "permission", "denied", "profile", "sqlite", "storage",
        "open", "file", "database", "key", "missing", "path", "system", "startup",
        "lock", "plugin", "initialize", "invalid", "failed", "provider", "runtime",
        "db", "bind", "tcp", "socket", "workspace", "core", "load", "security", "secret",
        "credential", "directory", "create", "access", "not found", "unsupported",
        "error", "panic", "thread", "network", "home", "service", "log", "data",
        "identity", "sandbox", "cache", "cannot", "refused", "http", "write", "read",
        "start", "agent", "pid", "session", "migration", "model", "timeout", "platform",
        "command", "privilege", "settings", "parent", "operation", " unavailable",
    ];
    let matched: Vec<_> = labels.into_iter().filter(|s| last.contains(s)).collect();
    if matched.is_empty() { format!("unclassified, {} stderr bytes", stderr.len()) }
    else { matched.join(" ") }
}

pub(crate) const REAP_BUDGET: Duration = Duration::from_secs(5);

/// Collect one independently cancellable job under an already active lease.
pub(crate) fn capture_job(
    job: &Job,
    token: BorrowedHandle<'_>,
    launch: Launch<'_>,
    input: Vec<u8>,
    limits: CaptureLimits,
    on_start: impl FnOnce(u32) -> io::Result<()>,
    mut cancelled: impl FnMut() -> bool,
    reaped: &mut bool,
    want_ready: bool,
    on_ready: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<CapturedRun> {
    let mut reap = || {
        job.terminate_and_confirm(REAP_BUDGET)?;
        *reaped = true;
        Ok(())
    };
    let launched = (|| {
        if input.len() > 1024 * 1024
            || limits.combined > 8 * 1024 * 1024
            || limits.wall.is_some_and(|wall| wall.is_zero())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Legacy job limits",
            ));
        }
        if cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Legacy job cancelled before launch",
            ));
        }
        let pipes = legacy_launch::WorkloadPipes::new()?;
        let start = Instant::now();
        let child = legacy_launch::start(token, job.as_handle(), launch, pipes.workload())?;
        Ok((child, pipes.into_host(), start))
    })();
    let (child, host, start) = match launched {
        Ok(value) => value,
        Err(error) => {
            reap()?;
            return Err(error);
        }
    };
    if let Err(error) = on_start(child.id()) {
        reap()?;
        return Err(error);
    }
    capture_process(
        &child, host, start, input, limits, cancelled, reap, want_ready, on_ready,
    )
}

impl<'a> LegacyRunLease<'a> {
    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn service_ingress(&self) -> crate::legacy_network::ServiceIngress {
        self.fence.service_ingress()
    }

    /// Flush the full recovery record, install the fence, then change ACLs.
    /// Incomplete admission keeps the durable marker for trusted recovery.
    pub(crate) fn arm(
        directory: &'a TrustedJournalDir,
        account: &str,
        expected_sid: &str,
        capability: [u32; 4],
        plan_for: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<Self> {
        if capability == [0; 4] {
            return Err(io::Error::other("empty Legacy task capability"));
        }
        let sid = legacy_identity::verify_local_account(account, expected_sid)?;
        let plan = plan_for(&sid, capability)?;
        if !plan.matches_task(&sid, capability) {
            return Err(io::Error::other(
                "file authorization does not match this Legacy account and task",
            ));
        }
        plan.verify_recovery_volume(directory)?;
        let fence = RetainedFenceKeys::new()?;
        let keys = fence.journal_words();
        let journal = TrustedRunJournal::new(directory);
        let record = RunRecord {
            fence: FenceRecord {
                lease_id: keys[0],
                account: account.to_owned(),
                sid: expected_sid.to_owned(),
                keys,
            },
            files: plan.recovery_entries(),
        };
        let mut journal_written = false;
        let applied = plan.apply_after(|entries| {
            if entries != record.files {
                return Err(io::Error::other(
                    "Legacy ACL plan changed before journaling",
                ));
            }
            journal.write_before_install(&record)?;
            journal_written = true;
            fence.install(expected_sid)
        });
        let files = match applied {
            Ok(files) => files,
            Err(error) if journal_written => {
                // No worker has ever joined this fresh Job. Only retire the
                // exact lease after independently rechecking the persisted
                // DACL state via the existing recovery path. Ambiguity keeps
                // the journal and fence in place.
                let recovered = journal
                    .restore_files_after_reap(&record)
                    .and_then(|()| fence.retire_after_reap())
                    .and_then(|()| journal.remove_after_cleanup(&record));
                if let Err(recovery) = recovered {
                    return Err(io::Error::other(format!(
                        "{error}; Legacy cleanup remains pending: {recovery}"
                    )));
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            journal,
            record,
            fence,
            files: Some(files.into_journal_pins()),
            sid,
            capability,
        })
    }

    pub(crate) fn token(
        &self,
        base: BorrowedHandle<'_>,
    ) -> io::Result<std::os::windows::io::OwnedHandle> {
        legacy_token::create_task_token(
            base,
            &self.sid,
            self.capability,
            LegacyWritePolicy::CodexCompatible,
        )
    }

    /// The coordinator calls this only after every admitted Job is confirmed empty.
    pub(crate) fn finish_after_reap(mut self) -> io::Result<()> {
        self.restore_after_reap()?;
        self.fence.retire_after_reap()?;
        self.journal.remove_after_cleanup(&self.record)
    }

    fn restore_after_reap(&mut self) -> io::Result<()> {
        self.files.take();
        self.journal.restore_files_after_reap(&self.record)
    }
}

#[cfg(test)]
impl<'a> LegacyRunGuard<'a> {
    pub(crate) fn arm(
        directory: &'a TrustedJournalDir,
        account: &str,
        expected_sid: &str,
        capability: [u32; 4],
        plan_for: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<Self> {
        Ok(Self {
            job: Job::new()?,
            lease: LegacyRunLease::arm(directory, account, expected_sid, capability, plan_for)?,
            start_attempted: false,
        })
    }

    pub(crate) fn start(
        &mut self,
        base: BorrowedHandle<'_>,
        launch: Launch<'_>,
        pipes: StdioPipes<'_>,
    ) -> io::Result<StartedProcess> {
        if std::mem::replace(&mut self.start_attempted, true) {
            return Err(io::Error::other(
                "a Legacy guard permits only one workload launch",
            ));
        }
        let token = self.lease.token(base)?;
        legacy_launch::start(token.as_handle(), self.job.as_handle(), launch, pipes)
    }

    pub(crate) fn finish(mut self, budget: Duration) -> io::Result<()> {
        self.job.terminate_and_confirm(budget)?;
        self.lease.restore_after_reap()?;
        self.lease.fence.retire_after_reap()?;
        self.lease.journal.remove_after_cleanup(&self.lease.record)
    }
}

#[cfg(test)]
impl Drop for LegacyRunGuard<'_> {
    fn drop(&mut self) {
        if self.lease.files.is_some() && self.job.terminate_and_confirm(REAP_BUDGET).is_ok() {
            let _ = self.lease.restore_after_reap();
        }
    }
}

#[cfg(test)]
mod ready_line_tests {
    use super::*;

    #[test]
    fn service_capture_publishes_once_drains_both_pipes_and_bounds_the_total() {
        use std::process::{Command, Stdio};
        let pipes = legacy_launch::WorkloadPipes::new().unwrap();
        let ends = pipes.workload();
        let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        // Use real Windows anonymous pipes. No sandbox or elevated token needed.
        let mut child = Command::new(shell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::WriteLine('first-line'); [Console]::Out.Flush(); \
                 [Console]::Write('a' * 65536); [Console]::Error.Write('b' * 128); exit 0",
            ])
            .stdin(Stdio::from(ends.stdin.try_clone_to_owned().unwrap()))
            .stdout(Stdio::from(ends.stdout.try_clone_to_owned().unwrap()))
            .stderr(Stdio::from(ends.stderr.try_clone_to_owned().unwrap()))
            .spawn()
            .unwrap();
        let process = StartedProcess::from_test_child(&child).unwrap();
        let mut notices = Vec::new();
        let result = capture_process(
            &process,
            pipes.into_host(),
            Instant::now(),
            Vec::new(),
            CaptureLimits {
                wall: Some(Duration::from_secs(15)),
                stdout: 16384,
                stderr: 16384,
                combined: 16384,
            },
            || false,
            || {
                if child.try_wait()?.is_none() {
                    child.kill()?;
                }
                child.wait().map(|_| ())
            },
            true,
            |line| {
                assert_eq!(process.wait(Duration::ZERO)?, None);
                notices.push(line.to_vec());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(result.status, CapturedExit::Exited(0));
        assert_eq!(notices, [b"first-line".to_vec()]);
        assert_eq!(result.stdout, vec![b'a'; 16384 - 128]);
        assert_eq!(result.stderr, vec![b'b'; 128]);
    }

    #[test]
    fn take_ready_line_strips_crlf_and_keeps_the_remaining_bytes() {
        let mut output = b"{\"type\":\"ready\"}\r\nlater".to_vec();
        let line = take_ready_line(&mut output).unwrap().unwrap();
        assert_eq!(line, b"{\"type\":\"ready\"}");
        assert_eq!(output, b"later");
    }

    #[test]
    fn take_ready_line_waits_for_a_newline_and_rejects_oversize_or_empty() {
        let mut pending = b"partial".to_vec();
        assert!(take_ready_line(&mut pending).unwrap().is_none());
        let mut empty = b"\n".to_vec();
        assert!(take_ready_line(&mut empty).is_err());
        let mut oversize = vec![b'a'; crate::legacy_run_request::MAX_READY_LINE + 1];
        assert!(take_ready_line(&mut oversize).is_err());
    }

    #[test]
    fn maximum_line_may_split_before_lf() {
        let mut buffer = vec![b'x'; crate::legacy_run_request::MAX_READY_LINE];
        buffer.push(b'\r');
        assert_eq!(take_ready_line(&mut buffer).unwrap(), None);
        buffer.extend(b"\nrest");
        assert_eq!(
            take_ready_line(&mut buffer).unwrap().unwrap().len(),
            crate::legacy_run_request::MAX_READY_LINE
        );
        assert_eq!(buffer, b"rest");
    }

    #[test]
    fn diagnostic_tail_keeps_only_the_newest_bytes() {
        let mut output = b"abcdef".to_vec();
        trim_tail(&mut output, 3);
        assert_eq!(output, b"def");
    }
}
