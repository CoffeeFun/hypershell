//! Feature-gated Legacy execution using an installed workspace and exact-file grants.
#![forbid(unsafe_op_in_unsafe_fn)]
use crate::{
    legacy_acl::{self, ExactAccess, ExactTarget, PlannedAcl},
    legacy_file_plan::LegacyFilePlan,
    legacy_installation::InstalledController,
    legacy_launch,
    legacy_local_pipe::{AuthenticatedPeer, LocalPipe},
    legacy_run_guard::{CaptureLimits, CapturedRun},
    legacy_run_request::RunIntent,
};
use std::{
    ffi::{OsStr, OsString},
    fs::OpenOptions,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    path::Path,
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    },
    System::StationsAndDesktops::{
        CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
        GetProcessWindowStation, SetProcessWindowStation, HDESK, HWINSTA,
    },
};

pub(crate) const ID: &str = "internal-trial";
pub(crate) const GENERATION: u64 = 1;
pub(crate) const OUTPUT: usize = 2 * 1024 * 1024;
const STREAM: usize = 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct TrialLimits {
    wall: Option<Duration>,
    output: usize,
}

impl TrialLimits {
    fn from_restrictions(
        policy_ms: Option<u64>,
        timeout: Option<Duration>,
        output: Option<u64>,
    ) -> Self {
        Self {
            wall: policy_ms
                .map(Duration::from_millis)
                .into_iter()
                .chain(timeout)
                .min()
                .map(|limit| limit.max(Duration::from_millis(1))),
            output: output.unwrap_or(OUTPUT as u64).min(OUTPUT as u64) as usize,
        }
    }
}

const RESULT_MAGIC: &[u8; 8] = b"HSLRES4\0";
const HEADER: usize = 36;
const SHARED_CLEANUP_PENDING: u32 = 1 << 31;

pub(crate) struct TrialResult {
    pub kind: u32,
    pub pending_shared_cleanup: bool,
    pub code: u32,
    pub pid: Option<u32>,
    pub queue_duration: Duration,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn reply(
    run: CapturedRun,
    pending_shared_cleanup: bool,
    queue_duration: Duration,
) -> Vec<u8> {
    use crate::legacy_run_guard::CapturedExit::*;
    let (kind, code): (u32, u32) = match run.status {
        Exited(code) => (0, code),
        Cancelled => (1, 130),
        Timeout => (2, 124),
        OutputLimit => (3, 125),
    };
    let mut frame = Vec::with_capacity(HEADER + run.stdout.len() + run.stderr.len());
    frame.extend_from_slice(RESULT_MAGIC);
    frame.extend_from_slice(&code.to_le_bytes());
    let flags = if pending_shared_cleanup {
        SHARED_CLEANUP_PENDING
    } else {
        0
    };
    frame.extend_from_slice(&(kind | flags).to_le_bytes());
    frame.extend_from_slice(&run.pid.to_le_bytes());
    frame.extend_from_slice(&(run.stdout.len() as u32).to_le_bytes());
    frame.extend_from_slice(&(run.stderr.len() as u32).to_le_bytes());
    frame.extend_from_slice(&(queue_duration.as_millis() as u64).to_le_bytes());
    frame.extend_from_slice(&run.stdout);
    frame.extend_from_slice(&run.stderr);
    frame
}

#[derive(Debug)]
pub(crate) enum TrialFailure {
    QueueFull,
    QueueTimeout(Duration),
    Cancelled(Duration),
    CleanupBlocked(Duration),
    Other(io::Error, Duration),
}

impl From<io::Error> for TrialFailure {
    fn from(error: io::Error) -> Self {
        Self::Other(error, Duration::ZERO)
    }
}

pub(crate) fn rejected_reply(
    failure: TrialFailure,
    cleanup_clear: impl FnOnce() -> bool,
) -> Vec<u8> {
    // Only the first three cases are known to precede any workspace changes.
    // Another job's active lease may legitimately keep the global journal open.
    let (error, queued, cleanup_confirmed) = match failure {
        TrialFailure::QueueFull => (
            "Legacy execution queue is full".into(),
            Duration::ZERO,
            true,
        ),
        TrialFailure::QueueTimeout(wait) => (
            format!(
                "Legacy workspace admission timed out after {} seconds",
                QUEUE_BUDGET.as_secs()
            ),
            wait,
            true,
        ),
        TrialFailure::Cancelled(wait) => (
            "Legacy admission cancelled before launch".into(),
            wait,
            true,
        ),
        TrialFailure::CleanupBlocked(wait) => (
            "Legacy admission blocked by unconfirmed cleanup".into(),
            wait,
            false,
        ),
        TrialFailure::Other(error, wait) => (error.to_string(), wait, cleanup_clear()),
    };
    // This is visible only to the explicitly Registered caller in a trial build.
    // Report an admission or cleanup error without returning workload stdout.
    let mut stderr = format!("hypershell: internal Legacy trial: {error}\n").into_bytes();
    stderr.truncate(512);
    let mut frame = Vec::with_capacity(HEADER + stderr.len());
    frame.extend_from_slice(RESULT_MAGIC);
    frame.extend_from_slice(&125u32.to_le_bytes());
    frame.extend_from_slice(&(if cleanup_confirmed { 4u32 } else { 5u32 }).to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&(stderr.len() as u32).to_le_bytes());
    frame.extend_from_slice(&(queued.as_millis() as u64).to_le_bytes());
    frame.extend(stderr);
    frame
}

pub(crate) fn request(
    expected_pid: impl Fn() -> io::Result<u32>,
    document_hash: &str,
    workspace: &Path,
    argv: &[std::ffi::OsString],
    input: &[u8],
    limits: TrialLimits,
    cancelled: impl Fn() -> bool,
    mut started: impl FnMut(u32),
    ready: bool,
    mut on_ready: impl FnMut(&[u8]),
) -> io::Result<TrialResult> {
    let string = |s: &OsStr| {
        s.to_str()
            .map(str::to_owned)
            .ok_or_else(|| refused("non-Unicode trial arguments"))
    };
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| refused("missing trial program"))?;
    let request = RunIntent {
        registration: ID.to_owned(),
        generation: GENERATION,
        args: args.iter().map(|s| string(s)).collect::<io::Result<_>>()?,
        trial: crate::legacy_run_request::TrialBinding {
            program: string(program)?,
            workspace: string(workspace.as_os_str())?,
            document_hash: document_hash.to_owned(),
            stdin_length: u32::try_from(input.len()).map_err(io::Error::other)?,
            timeout_ms: limits.wall.map(|wall| wall.as_millis() as u64),
            max_output_bytes: Some(limits.output as u64),
        },
    };
    let mut observed_pid = None;
    let wire = if ready {
        crate::legacy_run_request::encode_ready(&request)?
    } else {
        crate::legacy_run_request::encode(&request)?
    };
    let result = crate::legacy_local_pipe::call_trial(
        expected_pid,
        &wire,
        input,
        HEADER + limits.output.max(512),
        QUEUE_BUDGET + crate::legacy_local_pipe::REPLY_GRACE,
        limits.wall,
        cancelled,
        |pid| {
            observed_pid = Some(pid);
            started(pid);
        },
        ready,
        |line| on_ready(line),
    )?;
    decode_reply(&result, observed_pid)
}

fn decode_reply(result: &[u8], observed_pid: Option<u32>) -> io::Result<TrialResult> {
    if result.len() < HEADER || !result.starts_with(RESULT_MAGIC) {
        return Err(refused(
            "Legacy trial was refused; no workload result returned",
        ));
    }
    let code = u32::from_le_bytes(result[8..12].try_into().unwrap());
    let status = u32::from_le_bytes(result[12..16].try_into().unwrap());
    let pending_shared_cleanup = status & SHARED_CLEANUP_PENDING != 0;
    let kind = status & !SHARED_CLEANUP_PENDING;
    let pid = u32::from_le_bytes(result[16..20].try_into().unwrap());
    if kind > 5
        || (kind >= 4 && pending_shared_cleanup)
        || (kind >= 4) != (pid == 0)
        || (kind == 1 && code != 130)
        || (kind == 2 && code != 124)
        || (kind >= 3 && code != 125)
    {
        return Err(refused("invalid Legacy trial termination status"));
    }
    if kind < 4 && observed_pid != Some(pid) {
        return Err(refused(
            "Legacy broker reported a different workload identity",
        ));
    }
    let stdout = u32::from_le_bytes(result[20..24].try_into().unwrap()) as usize;
    let stderr = u32::from_le_bytes(result[24..28].try_into().unwrap()) as usize;
    if result.len() != HEADER + stdout + stderr {
        return Err(refused("malformed Legacy trial result"));
    }
    Ok(TrialResult {
        kind,
        pending_shared_cleanup,
        code,
        pid: (pid != 0).then_some(pid),
        queue_duration: Duration::from_millis(u64::from_le_bytes(
            result[28..36].try_into().unwrap(),
        )),
        stdout: result[HEADER..HEADER + stdout].to_vec(),
        stderr: result[HEADER + stdout..].to_vec(),
    })
}

/// Shared runtime adapter for the installed, explicit scoped Legacy profile.
#[derive(Debug)]
pub(crate) struct TrialPrepared {
    job: hypershell_core::execution::JobSpec,
    report: hypershell_core::backend::PreparationReport,
    effective: serde_json::Value,
}

impl TrialPrepared {
    pub(crate) fn prepare(
        mut job: hypershell_core::execution::JobSpec,
    ) -> Result<Self, hypershell_core::execution::ExecutionError> {
        use hypershell_core::backend::PreparationReport;
        use hypershell_core::execution::{CleanupScope, ExecutionError};
        crate::legacy_registration::profile_for_hash(job.snapshot.document_hash())
            .map_err(|error| ExecutionError::Rejected(error.to_string()))?;
        if job.snapshot.declaration().runtime.backend != "windows.legacy"
            || !job.env.is_empty()
            || job.pool.is_some()
            || job.interactive_stdio
            || job.stream_output
        {
            return Err(ExecutionError::Rejected(
                "unsupported internal Legacy run parameters".into(),
            ));
        }
        let workspace = job.snapshot.workspace_root();
        if let Some(cwd) = &job.cwd {
            if !crate::legacy_file_plan::same_local_path(cwd, workspace)? {
                return Err(ExecutionError::Rejected(
                    "Legacy cwd must be the authorized workspace".into(),
                ));
            }
        }
        let restrictions = job.snapshot.job_restrictions();
        if !restrictions.capability_drop.is_empty() || !restrictions.additional_deny.is_empty() {
            return Err(ExecutionError::Rejected(
                "unsupported Legacy capability or deny override".into(),
            ));
        }
        if let Some(fs) = &restrictions.filesystem {
            if fs.read_write.is_some()
                || !fs.deny.is_empty()
                || fs.read_only.as_ref().is_some_and(|paths| !paths.is_empty())
            {
                return Err(ExecutionError::Rejected(
                    "unsupported Legacy filesystem override".into(),
                ));
            }
            if job.python.is_some() && fs.read_only.is_some() {
                return Err(ExecutionError::Rejected(
                    "job.filesystem.read_only excludes the Python runtime installation".into(),
                ));
            }
        }
        if let Some(python) = &job.python {
            if let hypershell_core::execution::PythonJob::Path { path } = python {
                if !crate::legacy_file_plan::local_path_within(path, workspace)? {
                    return Err(ExecutionError::Rejected(
                        "Legacy Python script is outside the authorized workspace".into(),
                    ));
                }
            }
            let (argv, _library, input) =
                crate::python::prepare(python, workspace, job.stdin.as_deref())?;
            job.argv = argv.into_iter().map(OsString::from).collect();
            job.stdin = Some(input);
        }
        if job.argv.is_empty()
            || job
                .stdin
                .as_ref()
                .is_some_and(|bytes| bytes.len() > crate::legacy_run_request::MAX_INPUT)
        {
            return Err(ExecutionError::Rejected(
                "Legacy requires a command and at most 1 MiB of stdin".into(),
            ));
        }
        let wall_time_ms = job.snapshot.limits().timeout_ms();
        Ok(Self {
            job,
            report: PreparationReport {
                backend: "windows.legacy",
                cleanup_scope: CleanupScope::ProcessTree,
                controls: crate::backend::legacy_controls(true),
                details: crate::backend::legacy_boundary_details(serde_json::json!({
                    "resource_budget": {"wall_time_ms": wall_time_ms},
                })),
            },
            effective: crate::backend::legacy_boundary_details(serde_json::json!({
                "direct_network": "deny",
                "wall_time_ms": wall_time_ms,
                "live_checks_at_launch": true,
            })),
        })
    }

    fn execute_with(
        &self,
        limits: TrialLimits,
        stopped: impl Fn() -> bool,
        revoked: impl Fn() -> bool,
        started: impl FnMut(u32),
        ready: bool,
        on_ready: impl FnMut(&[u8]),
    ) -> Result<hypershell_core::backend::TaskOutcome, hypershell_core::execution::ExecutionError>
    {
        use hypershell_core::{backend::TaskOutcome, execution::TerminationReason};
        let start = std::time::Instant::now();
        let outcome = crate::legacy_service::run_legacy_trial(
            self.job.snapshot.document_hash(),
            self.job.snapshot.workspace_root(),
            &self.job.argv,
            self.job.stdin.as_deref().unwrap_or_default(),
            limits,
            stopped,
            started,
            ready,
            on_ready,
        );
        let result = match outcome {
            Ok(result) => result,
            Err(error) => TrialResult {
                kind: 5,
                pending_shared_cleanup: false,
                code: 125,
                pid: None,
                queue_duration: Duration::ZERO,
                stdout: Vec::new(),
                stderr: format!("hypershell: internal Legacy trial: {error}\n").into_bytes(),
            },
        };
        let reason = match result.kind {
            0 => TerminationReason::Exited {
                code: result.code as i32,
            },
            1 if revoked() => TerminationReason::Revoked,
            1 => TerminationReason::Killed,
            2 => TerminationReason::Timeout,
            3 => TerminationReason::OutputLimit,
            _ => TerminationReason::RuntimeError {
                message: String::from_utf8_lossy(&result.stderr).trim().to_owned(),
            },
        };
        Ok(TaskOutcome {
            pid: result.pid,
            reason,
            exit_code: result.code as i32,
            stdout: result.stdout,
            // Broker diagnostics belong to the termination reason, not
            // workload stderr and not its byte budget.
            stderr: if result.kind < 4 {
                result.stderr
            } else {
                Vec::new()
            },
            elapsed: start.elapsed(),
            queue_duration: result.queue_duration,
            cleanup_completed: result.kind <= 4,
            details: crate::backend::legacy_boundary_details(serde_json::json!({
                "shared_workspace_cleanup_pending": result.pending_shared_cleanup
            })),
        })
    }
}

impl hypershell_core::backend::PreparedTask for TrialPrepared {
    fn report(&self) -> &hypershell_core::backend::PreparationReport {
        &self.report
    }
    fn effective_policy(&self) -> &serde_json::Value {
        &self.effective
    }
    fn discard(self: Box<Self>) -> Result<(), hypershell_core::execution::ExecutionError> {
        Ok(())
    }
    fn execute(
        self: Box<Self>,
        control: std::sync::Arc<hypershell_core::backend::TaskControl>,
    ) -> Result<hypershell_core::backend::TaskOutcome, hypershell_core::execution::ExecutionError>
    {
        use hypershell_core::backend::{TaskSignal, TaskStop};
        let limits = TrialLimits::from_restrictions(
            self.job.snapshot.limits().timeout_ms(),
            self.job.timeout.into_iter().chain(control.timeout()).min(),
            self.job
                .max_output_bytes
                .into_iter()
                .chain([control.output_limit() as u64])
                .min(),
        );
        let ready = self.job.ready_stdout_line || control.ready_stdout_line();
        let publisher = control.clone();
        let outcome = self.execute_with(
            limits,
            || {
                control.stop_reason().is_some()
                    || control
                        .take_signals()
                        .any(|s| !matches!(s, TaskSignal::WindowChanged))
            },
            || control.stop_reason() == Some(TaskStop::Revoked),
            |pid| control.mark_started(pid),
            ready,
            |line| publisher.publish_ready_stdout_line(line.to_vec()),
        )?;
        Ok(outcome)
    }
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn random_cap() -> io::Result<[u32; 4]> {
    let mut words = [0u32; 4];
    // SAFETY: the byte view covers exactly the fully writable array.
    let rc = unsafe {
        BCryptGenRandom(
            null_mut(),
            words.as_mut_ptr().cast(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if rc != 0 || words == [0; 4] {
        return Err(io::Error::other(
            "Legacy trial capability generation failed",
        ));
    }
    Ok(words)
}

fn plan_exact(
    root: &Path,
    plan: &LegacyFilePlan,
    sid: &[u8; 28],
    words: [u32; 4],
    (caller, root_id): ([u8; 28], crate::legacy_file_plan::FileIdentity),
) -> io::Result<PlannedAcl> {
    use crate::legacy_file_plan::{local_path_within, same_local_path};
    let mut targets = Vec::new();
    let mut capture = |object: &crate::legacy_file_plan::VerifiedObject,
                       access,
                       retain_owned|
     -> io::Result<()> {
        let expected = legacy_acl::FileIdentity {
            volume_serial: object.identity.volume_serial,
            file_index: object.identity.file_index,
            directory: object.directory,
        };
        let (file, pins) = crate::legacy_file_plan::open_scoped_acl_target(
            &object.path,
            object.directory,
            root,
            root_id,
            READ_CONTROL | WRITE_DAC,
        )?;
        if legacy_acl::FileIdentity::inspect(&file)? != expected {
            return Err(refused("Legacy trial object changed after policy compile"));
        }
        let owner = legacy_acl::inspect_workspace_owner(&file)?;
        if retain_owned && owner == sid {
            // Existing task-owned artifacts in the approved writable subtree
            // keep their own DACL. The broker must not grant more rights to
            // them or treat them as a protected/installer-owned target.
            return Ok(());
        }
        if owner != caller {
            return Err(refused(
                "Legacy ACL target is not owned by its registered principal",
            ));
        }
        targets.push(ExactTarget {
            expected,
            file,
            _parent_pins: pins,
            access,
        });
        Ok(())
    };
    if !same_local_path(&plan.workspace, root)? {
        return Err(refused(
            "Legacy workspace does not match the installed plan",
        ));
    }
    if plan.workspace_objects.len() > legacy_acl::MAX_TARGETS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Legacy workspace contains {} objects; the current limit is {} (including the workspace root)",
                plan.workspace_objects.len(),
                legacy_acl::MAX_TARGETS,
            ),
        ));
    }
    let mut saw_root = false;
    for object in &plan.workspace_objects {
        if !local_path_within(&object.path, root)? {
            return Err(refused("unregistered object in Legacy workspace plan"));
        }
        let is_root = same_local_path(&object.path, root)?;
        saw_root |= object.directory && is_root;
        let mut readonly = false;
        let mut protected_descendant = false;
        for protected in &plan.read_only {
            readonly |= local_path_within(&object.path, protected)?;
            protected_descendant |= local_path_within(protected, &object.path)?;
        }
        for protected in &plan.absent_optional {
            protected_descendant |= local_path_within(protected, &object.path)?;
        }
        let access = match (object.directory, readonly) {
            (true, true) => ExactAccess::DirectoryReadOnly,
            (true, false) if is_root || protected_descendant => ExactAccess::DirectoryCreate,
            (true, false) => ExactAccess::DirectoryCreateDelete,
            (false, true) => ExactAccess::ReadOnly,
            (false, false) => ExactAccess::ReadWriteDelete,
        };
        capture(object, access, !is_root && !readonly)?;
    }
    if !saw_root {
        return Err(refused("Legacy trial workspace root is not pinned"));
    }
    let mut acl = legacy_acl::plan_scoped_files(targets, &caller, sid, words)?;
    for object in &plan.workspace_objects {
        acl.label_target(
            legacy_acl::FileIdentity {
                volume_serial: object.identity.volume_serial,
                file_index: object.identity.file_index,
                directory: object.directory,
            },
            &object.path,
        );
    }
    Ok(acl)
}

// The registered caller, installed worker, and effective built-in profile are
// fixed for the lifetime of this controller. The key below identifies their
// workspace authorization; timeouts and output limits remain per request.
struct ActiveWorkspace<'a> {
    identity: crate::legacy_file_plan::FileIdentity,
    root: std::path::PathBuf,
    lease: crate::legacy_run_guard::LegacyRunLease<'a>,
    namespace: crate::legacy_namespace::Namespace,
    jobs: usize,
    unconfirmed: bool,
}

#[derive(Default)]
struct Admission<'a> {
    tickets: std::collections::VecDeque<u64>,
    next_ticket: u64,
    active: Option<ActiveWorkspace<'a>>,
    failed_cleanup: bool,
}

pub(crate) struct TrialCoordinator<'a> {
    installed: &'a InstalledController,
    admission: std::sync::Mutex<Admission<'a>>,
    changed: std::sync::Condvar,
    authorizing: std::sync::atomic::AtomicBool,
    connections: std::sync::atomic::AtomicUsize,
}

const RUN_CONNECTIONS: usize = 4;
// Preserve the original four 143-second admission slots as a single fixed
// wait budget. A running job's wall_time never extends another caller's wait.
const QUEUE_BUDGET: Duration = Duration::from_secs(572);

impl Admission<'_> {
    fn check_waiter(
        &mut self,
        ticket: u64,
        elapsed: Duration,
        cancelled: bool,
    ) -> Result<(), TrialFailure> {
        let failure = if self.failed_cleanup || self.active.as_ref().is_some_and(|a| a.unconfirmed)
        {
            TrialFailure::CleanupBlocked(elapsed)
        } else if cancelled {
            TrialFailure::Cancelled(elapsed)
        } else if elapsed >= QUEUE_BUDGET {
            TrialFailure::QueueTimeout(elapsed)
        } else {
            return Ok(());
        };
        self.tickets.retain(|waiting| *waiting != ticket);
        Err(failure)
    }
}

struct RunConnection<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for RunConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

impl<'a> TrialCoordinator<'a> {
    pub(crate) fn new(installed: &'a InstalledController) -> Self {
        Self {
            installed,
            admission: Default::default(),
            changed: Default::default(),
            authorizing: Default::default(),
            connections: Default::default(),
        }
    }

    pub(crate) fn ready(&self) -> bool {
        (self.authorizing.load(std::sync::atomic::Ordering::Acquire)
            || self.installed.ready_or_recoverable().unwrap_or(false))
            && crate::legacy_registration::Registration::validate_scoped_installation(
                self.installed.install_root(),
            )
            .is_ok()
    }

    fn reserve_connection(&self) -> Result<RunConnection<'_>, TrialFailure> {
        use std::sync::atomic::Ordering;
        self.connections
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < RUN_CONNECTIONS).then_some(count + 1)
            })
            .map_err(|_| TrialFailure::QueueFull)?;
        Ok(RunConnection(&self.connections))
    }

    fn enter(
        &self,
        peer: &AuthenticatedPeer,
        receipt: &crate::legacy_registration::RegisteredIntent,
        profile: &hypershell_core::policy::PolicyDeclaration,
        cancelled: impl Fn() -> bool,
    ) -> Result<Duration, TrialFailure> {
        let begin = std::time::Instant::now();
        let mut state = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("Legacy admission lock poisoned"))?;
        let ticket = state.next_ticket;
        state.next_ticket = state
            .next_ticket
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Legacy admission ticket exhausted"))?;
        state.tickets.push_back(ticket);
        loop {
            if let Err(failure) = state.check_waiter(ticket, begin.elapsed(), cancelled()) {
                self.changed.notify_all();
                return Err(failure);
            }
            // Compatible tasks can join an existing authorization even when
            // another workspace is queued. FIFO still governs new leases.
            if let Some(active) = state.active.as_mut() {
                if active.identity == receipt.workspace_identity()
                    && crate::legacy_file_plan::same_local_path(&active.root, receipt.workspace())
                        .unwrap_or(false)
                {
                    active.jobs += 1;
                    state.tickets.retain(|waiting| *waiting != ticket);
                    self.changed.notify_all();
                    return Ok(begin.elapsed());
                }
            } else if state.tickets.front() == Some(&ticket) {
                state.tickets.pop_front();
                let queued = begin.elapsed();
                self.authorizing
                    .store(true, std::sync::atomic::Ordering::Release);
                let prepared = self.prepare(peer, receipt, profile);
                if prepared.is_err() {
                    self.authorizing
                        .store(false, std::sync::atomic::Ordering::Release);
                }
                self.changed.notify_all();
                state.active = Some(prepared.map_err(|error| TrialFailure::Other(error, queued))?);
                return Ok(queued);
            }
            (state, _) = self
                .changed
                .wait_timeout(state, Duration::from_millis(25))
                .map_err(|_| io::Error::other("Legacy admission lock poisoned"))?;
        }
    }

    fn prepare(
        &self,
        peer: &AuthenticatedPeer,
        receipt: &crate::legacy_registration::RegisteredIntent,
        profile: &hypershell_core::policy::PolicyDeclaration,
    ) -> io::Result<ActiveWorkspace<'a>> {
        self.installed.recover_before_run(peer)?;
        // Service configuration stores open each physical ancestor for
        // FILE_READ_ATTRIBUTES. The worker must never open our journal root.
        let install = self.installed.scratch_parent()?;
        let plan = if profile.document_hash()
            == crate::legacy_registration::installation_service_profile()?.document_hash()
        {
            receipt.plan_profile(profile, &crate::legacy_installation::program_data()?)?
        } else {
            receipt.plan_profile(profile, install)?
        };
        let caller = self.installed.bound_caller_sid();
        let root = receipt.workspace();
        let workspace_id = receipt.workspace_identity();
        let root_control = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root)?;
        let root_id = legacy_acl::FileIdentity::inspect(&root_control)?;
        if !root_id.directory
            || root_id.volume_serial != self.installed.install_root().volume_serial()
            || root_id.volume_serial != workspace_id.volume_serial
            || root_id.file_index != workspace_id.file_index
            || legacy_acl::inspect_workspace_owner(&root_control)? != caller
        {
            return Err(refused(
                "Legacy trial needs an authorized same-volume workspace root",
            ));
        }
        for missing in &plan.absent_optional {
            if !missing.parent().is_some_and(|parent| {
                crate::legacy_file_plan::same_local_path(parent, root).unwrap_or(false)
            }) {
                return Err(refused(
                    "Legacy namespace reservation escaped the registered root",
                ));
            }
        }
        let words = random_cap()?;
        let namespace = crate::legacy_namespace::Namespace::begin(
            self.installed.install_root(),
            install,
            receipt.workspace_pin(),
            root,
            root_id,
            &plan.absent_optional,
            &plan.create_scratch,
            self.installed.worker_sid(),
        )?;
        let lease = self.installed.arm_lease(peer, words, |sid, cap| {
            plan_exact(root, &plan, sid, cap, (caller, workspace_id))
        });
        let lease = match lease {
            Ok(lease) => lease,
            Err(error) => {
                if self.installed.run_journal_empty()? {
                    namespace.finish(self.installed.install_root())?;
                }
                return Err(error);
            }
        };
        Ok(ActiveWorkspace {
            identity: workspace_id,
            root: root.to_owned(),
            lease,
            namespace,
            jobs: 1,
            unconfirmed: false,
        })
    }

    fn leave(&self, reaped: bool) -> io::Result<bool> {
        let mut state = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("Legacy admission lock poisoned"))?;
        let active = state
            .active
            .as_mut()
            .ok_or_else(|| io::Error::other("missing Legacy authorization"))?;
        active.unconfirmed |= !reaped;
        active.jobs -= 1;
        if active.jobs > 0 {
            return Ok(true);
        }
        let active = state.active.take().unwrap();
        // Leave the journal, fence and namespace marker for restart recovery
        // if even one process tree could not be confirmed empty.
        let result = if active.unconfirmed {
            Err(refused(
                "Legacy process tree cleanup could not be confirmed",
            ))
        } else {
            active
                .lease
                .finish_after_reap()
                .and_then(|()| active.namespace.finish(self.installed.install_root()))
        };
        state.failed_cleanup = result.is_err();
        self.authorizing
            .store(false, std::sync::atomic::Ordering::Release);
        self.changed.notify_all();
        result.map(|()| false)
    }

    pub(crate) fn run(
        &self,
        peer: &AuthenticatedPeer,
        request: &RunIntent,
        connection: &mut LocalPipe,
        ready_stdout_line: bool,
        stopped: impl Fn() -> bool,
    ) -> Result<(CapturedRun, bool, Duration), TrialFailure> {
        let _connection = self.reserve_connection()?;
        if request.registration != ID || request.generation != GENERATION {
            return Err(refused("Legacy trial registration is unavailable").into());
        }
        let binding = &request.trial;
        if stopped() || !connection.connected() {
            return Err(TrialFailure::Cancelled(Duration::ZERO));
        }
        let profile = crate::legacy_registration::profile_for_hash(&binding.document_hash)?;
        // The client cannot select service tail capture for a normal job, or
        // run a service as a batch job that would replay its bearer token.
        validate_service_mode(
            profile.document_hash(),
            ready_stdout_line,
            binding.stdin_length,
        )?;
        let input = connection.receive_trial_input(binding.stdin_length as usize, |sender| {
            self.installed.verify_status_peer(sender)
        })?;
        let receipt =
            self.installed
                .prepare_registered_intent(peer, request, profile.document_hash())?;
        let worker = self.installed.open_worker_primary(peer)?;
        let logon = crate::legacy_token::logon_sid_text(worker.as_handle())?;
        let words = random_cap()?;
        let [a, b, c, d] = words;
        let leaf = format!("task-{a:08x}{b:08x}{c:08x}{d:08x}");
        let job = crate::job::Job::new()?;
        let queue_duration = self.enter(peer, &receipt, &profile, || {
            stopped() || !connection.idle_client_alive()
        })?;
        let mut reaped = true;
        let result = (|| {
            let (token, scratch, ingress) = {
                let state = self
                    .admission
                    .lock()
                    .map_err(|_| io::Error::other("Legacy admission lock poisoned"))?;
                let active = state
                    .active
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing Legacy authorization"))?;
                let token = active.lease.token(worker.as_handle())?;
                let scratch = active.namespace.task_scratch(OsStr::new(&leaf), &logon)?;
                (token, scratch, active.lease.service_ingress())
            };
            let result = (|| {
                let desktop = Desktop::create(&logon, words)?;
                let system =
                    std::env::var_os("SystemRoot").ok_or_else(|| refused("missing SystemRoot"))?;
                let mut environment =
                    legacy_launch::private_environment(Path::new(&system), scratch.path())?;
                let model_endpoints = if ready_stdout_line {
                    crate::legacy_service_config::stage(
                        scratch.path(),
                        &self.installed.bound_caller_sid(),
                    )?
                } else {
                    Vec::new()
                };
                if let Some(git_root) = receipt.git_root() {
                    legacy_launch::add_registered_git_environment(
                        &mut environment,
                        Path::new(&system),
                        git_root,
                        receipt.program(),
                        receipt.workspace(),
                    )?;
                }
                let limits = TrialLimits::from_restrictions(
                    profile.document().resources.wall_time_ms(),
                    binding.timeout_ms.map(Duration::from_millis),
                    binding.max_output_bytes,
                );
                let child_pid = std::cell::Cell::new(0);
                // This dynamic session ends after capture/reap, before the
                // enclosing workspace can retire its account-wide blocks.
                let mut endpoint = None;
                // Model egress stays open for the whole job, including startup.
                let _model_egress = if ready_stdout_line {
                    ingress.open_egress(receipt.program(), &logon, &model_endpoints)?
                } else {
                    None
                };
                reaped = false;
                crate::legacy_run_guard::capture_job(
                    &job,
                    token.as_handle(),
                    receipt.launch(&environment, OsStr::new(&desktop.selector)),
                    input,
                    CaptureLimits {
                        wall: limits.wall,
                        stdout: limits.output.min(STREAM),
                        stderr: limits.output.min(STREAM),
                        combined: limits.output,
                    },
                    |pid| {
                        child_pid.set(pid);
                        connection.trial_started(pid)
                    },
                    || stopped() || !connection.idle_client_alive(),
                    &mut reaped,
                    ready_stdout_line,
                    |line| {
                        endpoint =
                            Some(ingress.open(child_pid.get(), receipt.program(), &logon)?);
                        connection.trial_ready(line)
                    },
                )
            })();
            if reaped {
                scratch.finish()?;
            }
            result
        })();
        drop(job);
        let failure = |error| TrialFailure::Other(error, queue_duration);
        let pending_shared_cleanup = self.leave(reaped).map_err(failure)?;
        Ok((
            result.map_err(failure)?,
            pending_shared_cleanup,
            queue_duration,
        ))
    }
}

fn validate_service_mode(hash: &str, ready: bool, stdin_length: u32) -> io::Result<()> {
    let service = crate::legacy_registration::installation_service_profile()?;
    if ready != (hash == service.document_hash()) || (ready && stdin_length != 0) {
        return Err(refused(
            "windows-legacy-core requires --ready-stdout-line and no stdin; ordinary Legacy jobs cannot request service mode",
        ));
    }
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

static DESKTOP_CREATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Desktop {
    selector: String,
    desktop: HDESK,
    station: HWINSTA,
}

impl Desktop {
    fn create(logon: &str, cap: [u32; 4]) -> io::Result<Self> {
        let _station_change = DESKTOP_CREATION
            .lock()
            .map_err(|_| io::Error::other("Legacy desktop lock poisoned"))?;
        let [a, b, c, d] = cap;
        let capability = format!("S-1-9-{a}-{b}-{c}-{d}");
        let label = format!("HyperShellTrial-{a}-{b}-{c}-{d}");
        let selector = format!(r"{label}\Task");
        let sddl = wide(&format!(
            "O:SYD:P(A;;GA;;;SY)(A;;GA;;;{logon})(A;;GA;;;{capability})"
        ));
        // SAFETY: fixed station/desktop, copied local descriptors, noninheritable
        // handles. Desktop creation holds the process window station lock.
        unsafe {
            let mut sd = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            struct Local(*mut core::ffi::c_void);
            impl Drop for Local {
                fn drop(&mut self) {
                    unsafe {
                        LocalFree(self.0);
                    }
                }
            }
            let own = Local(sd);
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: own.0,
                bInheritHandle: 0,
            };
            let previous = GetProcessWindowStation();
            if previous.is_null() {
                return Err(io::Error::last_os_error());
            }
            let station = CreateWindowStationW(wide(&label).as_ptr(), 0, 0x1000_0000, &attrs);
            if station.is_null() {
                return Err(io::Error::last_os_error());
            }
            if SetProcessWindowStation(station) == 0 {
                let error = io::Error::last_os_error();
                CloseWindowStation(station);
                return Err(error);
            }
            let desktop = CreateDesktopW(
                wide("Task").as_ptr(),
                null(),
                null(),
                0,
                0x1000_0000,
                &attrs,
            );
            let error = desktop.is_null().then(io::Error::last_os_error);
            if SetProcessWindowStation(previous) == 0 {
                std::process::abort();
            }
            if let Some(error) = error {
                CloseWindowStation(station);
                return Err(error);
            }
            Ok(Self {
                selector,
                desktop,
                station,
            })
        }
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        let _station_change = DESKTOP_CREATION
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy_registration::{installation_profile, profile_for_hash};

    #[test]
    fn admission_rejections_preserve_wait_and_report_only_this_jobs_cleanup() {
        let limit = Duration::from_secs(572);
        let mut state = Admission::default();
        state.tickets.extend([1, 2, 3, 4]);
        state
            .check_waiter(1, limit - Duration::from_millis(1), false)
            .unwrap();
        let timed = state.check_waiter(1, limit, false).unwrap_err();
        let cancelled = state
            .check_waiter(2, Duration::from_secs(3), true)
            .unwrap_err();
        state.failed_cleanup = true;
        let blocked = state.check_waiter(3, limit, true).unwrap_err();
        assert_eq!(state.tickets, [4]);
        for (failure, message, queued, kind) in [
            (timed, "timed out after 572 seconds", limit, 4),
            (
                cancelled,
                "cancelled before launch",
                Duration::from_secs(3),
                4,
            ),
            (TrialFailure::QueueFull, "queue is full", Duration::ZERO, 4),
            (blocked, "unconfirmed cleanup", limit, 5),
        ] {
            let frame = rejected_reply(failure, || panic!("unrelated global journal queried"));
            let result = decode_reply(&frame, None).unwrap();
            assert_eq!((result.code, result.kind, result.pid), (125, kind, None));
            assert_eq!(result.queue_duration, queued);
            assert!(String::from_utf8_lossy(&result.stderr).contains(message));
        }
    }

    #[test]
    fn authorization_failures_still_require_cleanup_confirmation() {
        for confirmed in [false, true] {
            let frame = rejected_reply(io::Error::other("authorization failed").into(), || {
                confirmed
            });
            let result = decode_reply(&frame, None).unwrap();
            assert_eq!(result.kind, if confirmed { 4 } else { 5 });
        }
    }

    #[test]
    fn broker_requires_the_exact_service_mode() {
        let service = crate::legacy_registration::installation_service_profile().unwrap();
        let batch = installation_profile(true).unwrap();
        assert!(super::validate_service_mode(service.document_hash(), true, 0).is_ok());
        assert!(super::validate_service_mode(service.document_hash(), true, 1).is_err());
        assert!(super::validate_service_mode(service.document_hash(), false, 0).is_err());
        assert!(super::validate_service_mode(batch.document_hash(), true, 0).is_err());
        assert!(super::validate_service_mode(batch.document_hash(), false, 12).is_ok());
    }

    #[test]
    fn legacy_installer_pins_distinct_wall_time_variants() {
        let standard = installation_profile(false).unwrap();
        let unlimited = installation_profile(true).unwrap();
        let service = crate::legacy_registration::installation_service_profile().unwrap();
        assert_ne!(standard.document_hash(), unlimited.document_hash());
        assert_ne!(standard.document_hash(), service.document_hash());
        for (profile, expected) in [
            (standard, Some(120_000)),
            (unlimited, None),
            (service, None),
        ] {
            let resolved = profile_for_hash(profile.document_hash()).unwrap();
            assert_eq!(resolved.document().resources.wall_time_ms(), expected);
        }
        assert!(profile_for_hash(&"0".repeat(64)).is_err());
    }

    #[test]
    fn broker_enforces_its_ceiling_even_if_the_request_omits_it() {
        let long = Duration::from_secs(900);
        let short = Duration::from_secs(1);
        let wall = |policy, job| TrialLimits::from_restrictions(policy, job, None).wall;
        assert_eq!(wall(None, None), None);
        assert_eq!(wall(None, Some(long)), Some(long));
        assert_eq!(wall(Some(120_000), Some(short)), Some(short));
        for job in [None, Some(long)] {
            assert_eq!(wall(Some(120_000), job), Some(Duration::from_secs(120)));
        }
    }
}
