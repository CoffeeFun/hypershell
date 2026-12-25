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
impl LegacyRunGuard<'_> {
    pub(crate) fn capture(
        self,
        base: BorrowedHandle<'_>,
        launch: Launch<'_>,
        input: Vec<u8>,
        limits: CaptureLimits,
        on_start: impl FnOnce(u32) -> io::Result<()>,
        cancelled: impl FnMut() -> bool,
    ) -> io::Result<CapturedRun> {
        let token = self.lease.token(base)?;
        let result = capture_job(
            &self.job,
            token.as_handle(),
            launch,
            input,
            limits,
            on_start,
            cancelled,
            &mut false,
            true,
            |_, _, _| Ok(()),
        );
        self.finish(REAP_BUDGET)?;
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

fn poll_process(
    child: &StartedProcess,
    start: Instant,
    wall: Option<Duration>,
    cancelled: bool,
    pump: impl FnOnce() -> io::Result<bool>,
) -> io::Result<Option<CapturedExit>> {
    if cancelled {
        return Ok(Some(CapturedExit::Cancelled));
    }
    if wall.is_some_and(|wall| start.elapsed() >= wall) {
        return Ok(Some(CapturedExit::Timeout));
    }
    if pump()? {
        return Ok(Some(CapturedExit::OutputLimit));
    }
    Ok(child.wait(Duration::ZERO)?.map(CapturedExit::Exited))
}

/// The broker is the only reader of each host end. Limit each pump so a busy
/// stdout producer cannot starve stderr or prevent stop/disconnect checks.
fn pump(
    reader: &mut File,
    output: &mut Vec<u8>,
    stream_limit: usize,
    combined_remaining: &mut usize,
    sent: &mut u64,
    stderr: bool,
    capture: bool,
    on_output: &mut impl FnMut(bool, u64, &[u8]) -> io::Result<()>,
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
        .min(stream_limit.saturating_sub(*sent as usize))
        .min(*combined_remaining);
    if capture {
        output.extend_from_slice(&buffer[..keep]);
        *sent += keep as u64;
    } else {
        for chunk in buffer[..keep].chunks(3072) {
            on_output(stderr, *sent, chunk)?;
            *sent += chunk.len() as u64;
        }
    }
    *combined_remaining -= keep;
    Ok(keep < read)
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
    capture_output: bool,
    mut on_output: impl FnMut(bool, u64, &[u8]) -> io::Result<()>,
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
    let budget = |limit| if limit == 0 { usize::MAX } else { limit };
    let mut remaining = budget(limits.combined);
    let stdout_limit = budget(limits.stdout);
    let stderr_limit = budget(limits.stderr);
    let (mut stdout_sent, mut stderr_sent) = (0u64, 0u64);
    let mut pump_both = || -> io::Result<(bool, bool)> {
        let before = (stdout_sent, stderr_sent);
        let limit = pump(
            &mut stdout,
            &mut out,
            stdout_limit,
            &mut remaining,
            &mut stdout_sent,
            false,
            capture_output,
            &mut on_output,
        )? | pump(
            &mut stderr,
            &mut err,
            stderr_limit,
            &mut remaining,
            &mut stderr_sent,
            true,
            capture_output,
            &mut on_output,
        )?;
        Ok((limit, before != (stdout_sent, stderr_sent)))
    };
    let capture: io::Result<CapturedExit> = (|| {
        writer
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
        loop {
            if let Some(status) = poll_process(child, start, limits.wall, cancelled(), || {
                Ok(pump_both()?.0)
            })? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(4));
        }
    })();
    // Reap descendants immediately; inherited writers can keep the pipes open.
    reap()?;
    let mut status = capture?;
    if matches!(status, CapturedExit::Exited(_)) {
        // After confirmed reap there are no more producers. Drain only
        // the residual buffered bytes without a blocking read.
        loop {
            let (limit, progress) = pump_both()?;
            if limit {
                status = CapturedExit::OutputLimit;
                break;
            }
            if !progress {
                break;
            }
        }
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
    Ok(CapturedRun {
        pid: child.id(),
        status,
        stdout: out,
        stderr: err,
    })
}

pub(crate) const REAP_BUDGET: Duration = Duration::from_secs(5);

fn reap_job(job: &Job, reaped: &mut bool) -> io::Result<()> {
    let result = job.terminate_and_confirm(REAP_BUDGET);
    *reaped = result.is_ok();
    result
}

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
    capture_output: bool,
    on_output: impl FnMut(bool, u64, &[u8]) -> io::Result<()>,
) -> io::Result<CapturedRun> {
    let launched = (|| {
        if input.len() > 1024 * 1024 || limits.wall.is_some_and(|wall| wall.is_zero()) {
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
            reap_job(job, reaped)?;
            return Err(error);
        }
    };
    if let Err(error) = on_start(child.id()) {
        reap_job(job, reaped)?;
        return Err(error);
    }
    capture_process(
        &child,
        host,
        start,
        input,
        limits,
        cancelled,
        || reap_job(job, reaped),
        capture_output,
        on_output,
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
        enforce_network: bool,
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
            if enforce_network { fence.install(expected_sid)?; }
            Ok(())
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
            lease: LegacyRunLease::arm(directory, account, expected_sid, capability, true, plan_for)?,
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

/// Own the pseudoconsole in the privileged broker, but launch the workload
/// only with the restricted worker token and the existing per-task Job.
#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn capture_terminal_job(
    job: &Job,
    token: BorrowedHandle<'_>,
    launch: Launch<'_>,
    limits: CaptureLimits,
    terminal_size: Option<[i16; 2]>,
    connection: &crate::legacy_local_pipe::LocalPipe,
    verify: impl Fn(&crate::legacy_local_pipe::AuthenticatedPeer) -> io::Result<()>,
    stopped: impl Fn() -> bool,
    reaped: &mut bool,
) -> io::Result<CapturedRun> {
    use crate::terminal;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    };
    *reaped = true; // no process has joined this new Job
    let (console, mut reader, mut writer) = terminal::create_console(terminal_size)?;

    let pending_output = Arc::new(terminal::PendingOutput::default());
    let exceeded = Arc::new(AtomicBool::new(false));
    let output_queue = pending_output.clone();
    let read_exceeded = exceeded.clone();
    let budget = |limit| if limit == 0 { usize::MAX } else { limit };
    let limit = budget(limits.stdout).min(budget(limits.combined));
    let output_worker = thread::spawn(move || -> io::Result<()> {
        // The queue holds only unsent bytes. Budgeting counts all accepted bytes.
        let mut remaining = limit;
        let mut buffer = [0u8; 8192];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                return Ok(());
            }
            let keep = count.min(remaining);
            remaining -= keep;
            output_queue.publish(&buffer[..keep])?;
            if keep < count {
                read_exceeded.store(true, Ordering::Release);
            }
        }
    });
    let start = Instant::now();
    *reaped = false;
    let child = match legacy_launch::start_terminal(token, job.as_handle(), launch, console) {
        Ok(child) => child,
        Err(error) => {
            let _ = reap_job(job, reaped);
            drop(writer);
            if terminal::close_console(console, Some(output_worker)).is_err() {
                *reaped = false;
            }
            return Err(error);
        }
    };
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(32);
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = stopping.clone();
    let input_worker = thread::spawn(move || -> io::Result<()> {
        for frame in rx {
            if stop.load(Ordering::Acquire) {
                break;
            }
            terminal::write_frame(&mut writer, console, &frame)?;
        }
        Ok(())
    });

    let mut sent = 0u64;
    let mut publish = || -> io::Result<bool> {
        let chunk = pending_output.take(3072);
        if chunk.is_empty() {
            return Ok(false);
        }
        connection.trial_output(false, sent, &chunk)?;
        sent += chunk.len() as u64;
        Ok(true)
    };
    let captured: io::Result<CapturedExit> = (|| {
        connection.trial_started(child.id())?;
        let mut pending = None;
        loop {
            let cancelled = stopped() || !connection.connected();
            let mut sent_output = false;
            if let Some(status) = poll_process(&child, start, limits.wall, cancelled, || {
                sent_output = publish()?;
                Ok(exceeded.load(Ordering::Acquire))
            })? {
                return Ok(status);
            }
            if input_worker.is_finished() || output_worker.is_finished() {
                return Err(io::Error::other(
                    "Legacy terminal relay stopped before workload exit",
                ));
            }
            if pending.is_none() {
                match connection.terminal_input(&verify) {
                    Ok(frame) => pending = frame,
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted || peer_closed(&error) =>
                    {
                        return Ok(CapturedExit::Cancelled);
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(frame) = pending.take() {
                match tx.try_send(frame) {
                    Ok(()) => {}
                    // Leave subsequent messages in the pipe until the input
                    // relay can make progress. The loop still checks job
                    // exit, wall time, cancellation and drains output.
                    Err(mpsc::TrySendError::Full(frame)) => pending = Some(frame),
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        return Err(io::Error::other("Legacy terminal input relay stopped"));
                    }
                }
            }
            if !sent_output {
                thread::sleep(Duration::from_millis(4));
            }
        }
    })();

    let drained = reap_job(job, reaped);
    stopping.store(true, Ordering::Release);
    drop(tx);
    if let Err(error) = terminal::stop_relay(input_worker, &stopping)
        .and_then(|()| terminal::close_console(console, Some(output_worker)))
    {
        *reaped = false;
        return Err(error);
    }
    drained?;
    let mut status = captured?;
    while publish()? {}
    if exceeded.load(Ordering::Acquire) && matches!(status, CapturedExit::Exited(_)) {
        status = CapturedExit::OutputLimit;
    }
    Ok(CapturedRun {
        pid: child.id(),
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    })
}

#[cfg(test)]
mod stream_tests {
    use super::*;

    #[test]
    fn poll_preserves_stop_timeout_and_output_precedence() {
        let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\cmd.exe");
        let mut child = std::process::Command::new(shell)
            .args(["/d", "/c", "exit", "17"])
            .spawn()
            .unwrap();
        let process = StartedProcess::from_test_child(&child).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(17));

        for (cancelled, wall, over_limit, expected) in [
            (true, Some(Duration::ZERO), true, CapturedExit::Cancelled),
            (false, Some(Duration::ZERO), true, CapturedExit::Timeout),
            (false, None, true, CapturedExit::OutputLimit),
            (false, None, false, CapturedExit::Exited(17)),
        ] {
            assert_eq!(
                poll_process(&process, Instant::now(), wall, cancelled, || {
                    assert!(!cancelled && wall.is_none());
                    Ok(over_limit)
                })
                .unwrap(),
                Some(expected),
            );
        }
    }

    fn run_child(capture: bool, combined: usize) -> (CapturedRun, [Vec<u8>; 2]) {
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
        let mut streams = [Vec::new(), Vec::new()];
        let result = capture_process(
            &process,
            pipes.into_host(),
            Instant::now(),
            Vec::new(),
            CaptureLimits {
                wall: Some(Duration::from_secs(15)),
                stdout: 0,
                stderr: 0,
                combined,
            },
            || false,
            || {
                if child.try_wait()?.is_none() {
                    child.kill()?;
                }
                child.wait().map(|_| ())
            },
            capture,
            |stderr, offset, bytes| {
                let dest = &mut streams[stderr as usize];
                assert_eq!(dest.len() as u64, offset);
                assert!(bytes.len() <= 3072);
                dest.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        (result, streams)
    }

    #[test]
    fn finite_output_keeps_the_allowed_prefix_exactly_once() {
        for capture in [true, false] {
            let (result, streams) = run_child(capture, 7);
            assert_eq!(result.status, CapturedExit::OutputLimit);
            assert_eq!(
                result.stdout.as_slice(),
                if capture { &b"first-l"[..] } else { &[] }
            );
            assert_eq!(
                streams[0].as_slice(),
                if capture { &[] } else { &b"first-l"[..] }
            );
        }
    }

    #[test]
    fn forward_drains_both_pipes_without_accumulating_history() {
        let (result, streams) = run_child(false, 0);
        assert_eq!(result.status, CapturedExit::Exited(0));
        assert_eq!(
            streams[0],
            [b"first-line\r\n".as_slice(), &vec![b'a'; 65536]].concat()
        );
        assert_eq!(streams[1], vec![b'b'; 128]);
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
    }
}
