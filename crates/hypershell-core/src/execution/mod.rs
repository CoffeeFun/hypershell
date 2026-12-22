//! Control-plane lifecycle shared by the CLI and the later SDK server.
//!
//! A backend owns a persistent launcher. Job threads only submit prepared
//! plans and collect results; they never fork or apply restrictions themselves.

mod output;
mod python;
use crate::{
    backend::{
        required_controls, Backend, BackendRegistry, PreparationReport, PreparedTask, Stage,
        TaskControl, TaskOutcome, TaskSignal, TaskStop,
    },
    policy::{ExpansionEntry, PolicySnapshot},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hypershell_policy::exec_rules::{Action, RuleSource};
pub(crate) use output::LiveOutput;
pub use output::OutputBatch;
pub use python::{PoolInfo, PythonJob};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    ffi::OsString,
    fmt, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex, MutexGuard, Weak,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Captured output is always bounded, including policies without a requested
/// output limit. Explicit smaller policy/job budgets take precedence.
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_CPU_PERCENT: u64 = 50;
pub const DEFAULT_MAX_PROCESSES: u64 = 128;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct JobResourceLimits {
    pub max_memory_bytes: Option<u64>,
    pub max_cpu_percent: Option<u64>,
    pub max_processes: Option<u64>,
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct ResolvedResourceLimits {
    pub max_memory_bytes: u64,
    pub max_cpu_percent: u64,
    pub max_processes: u32,
}
impl JobResourceLimits {
    pub fn validate(self) -> Result<(), ExecutionError> {
        if self.max_memory_bytes == Some(0) {
            return Err(ExecutionError::Rejected(
                "max_memory_bytes must be positive".into(),
            ));
        }
        if self
            .max_cpu_percent
            .is_some_and(|v| !(1..=100).contains(&v))
        {
            return Err(ExecutionError::Rejected(
                "max_cpu_percent must be 1..=100".into(),
            ));
        }
        if self
            .max_processes
            .is_some_and(|v| v == 0 || v >= u32::MAX as u64)
        {
            return Err(ExecutionError::Rejected(
                "max_processes must be 1..=4294967294".into(),
            ));
        }
        Ok(())
    }
    pub fn resolve(self) -> Result<ResolvedResourceLimits, ExecutionError> {
        self.validate()?;
        Ok(ResolvedResourceLimits {
            max_memory_bytes: self.max_memory_bytes.unwrap_or(DEFAULT_MAX_MEMORY_BYTES),
            max_cpu_percent: self.max_cpu_percent.unwrap_or(DEFAULT_MAX_CPU_PERCENT),
            max_processes: self.max_processes.unwrap_or(DEFAULT_MAX_PROCESSES) as u32,
        })
    }
}

#[derive(Debug, Clone)]
pub struct JobSpec {
    pub snapshot: Arc<PolicySnapshot>,
    pub argv: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<OsString, OsString>,
    /// `None` inherits the policy limit; a value can only tighten it.
    pub timeout: Option<Duration>,
    /// `None` inherits the policy limit or the capture safety budget.
    pub max_output_bytes: Option<u64>,
    pub resources: JobResourceLimits,
    /// Allow non-consuming reads of captured output before completion.
    pub stream_output: bool,
    /// Windows Legacy foreground output is consumed once without replay history.
    #[cfg(windows)]
    pub forward_output:
        Option<std::sync::mpsc::SyncSender<(crate::backend::OutputStream, Vec<u8>)>>,
    pub python: Option<PythonJob>,
    pub pool: Option<String>,
    /// Optional finite stdin payload materialized as the child's fd 0.
    pub stdin: Option<Vec<u8>>,
    /// Run the job on an interactive terminal: the backend allocates a
    /// PTY, the payload owns it as its controlling terminal, and the
    /// caller forwards input and mirrors output while the job runs.
    /// Only honored when no output limit is declared and stdio is not a
    /// socket capability (the backend keeps managed capture there).
    pub interactive_stdio: bool,
}

impl JobSpec {
    pub fn new<I, S>(snapshot: Arc<PolicySnapshot>, argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self {
            snapshot,
            argv: argv.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            timeout: None,
            max_output_bytes: None,
            resources: Default::default(),
            stream_output: false,
            #[cfg(windows)]
            forward_output: None,
            python: None,
            pool: None,
            stdin: None,
            interactive_stdio: false,
        }
    }
}

/// IDs are minted by the runtime, not deserialized from an untrusted result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct JobId(u64);

impl fmt::Display for JobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum JobState {
    Accepted,
    Prepared,
    Running,
    Exited,
    TimedOut,
    CpuLimit,
    Oom,
    OutputLimit,
    Killed,
    Revoked,
    SetupFailed,
    RuntimeError,
    Denied,
    Reaped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum TerminationReason {
    Exited { code: i32 },
    Signaled { signal: i32 },
    Timeout,
    CpuLimit,
    Oom,
    OutputLimit,
    Killed,
    Revoked,
    SetupFailed { stage: Stage, errno: i32 },
    RuntimeError { message: String },
    Denied { mechanism: String },
}

impl TerminationReason {
    /// Exit status shared by the platform backends and the lifecycle contract.
    ///
    /// Cancellation is `128 + SIGKILL` (137), timeout is 124, a normal payload
    /// exit passes through, and every infrastructure or limit failure is 125.
    pub fn lifecycle_exit_code(&self) -> i32 {
        const KILLED_EXIT_CODE: i32 = 128 + 9; // SIGKILL on Windows and Unix.
        match self {
            Self::Exited { code } => *code,
            Self::Timeout => 124,
            Self::Killed | Self::Revoked => KILLED_EXIT_CODE,
            _ => 125,
        }
    }

    fn state(&self) -> JobState {
        match self {
            Self::Exited { .. } | Self::Signaled { .. } => JobState::Exited,
            Self::Timeout => JobState::TimedOut,
            Self::CpuLimit => JobState::CpuLimit,
            Self::Oom => JobState::Oom,
            Self::OutputLimit => JobState::OutputLimit,
            Self::Killed => JobState::Killed,
            Self::Revoked => JobState::Revoked,
            Self::SetupFailed { .. } => JobState::SetupFailed,
            Self::RuntimeError { .. } => JobState::RuntimeError,
            Self::Denied { .. } => JobState::Denied,
        }
    }
}

#[derive(Debug)]
pub enum ExecutionError {
    Rejected(String),
    Unsupported(String),
    ExecutableNotFound,
    ExecutableDenied,
    CommandPermissionDenied {
        rule_index: Option<usize>,
    },
    Io(io::Error),
    InspectionCleanup(io::Error),
    WorkerStopped,
    WaitTimeout,
    UnknownJob,
    WrongBackend,
    InvalidTermination,
    RuntimeStopped,
    ShutdownFailed {
        jobs: Vec<JobId>,
        collector_failed: bool,
    },
}

impl ExecutionError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ExecutableNotFound => 127,
            Self::Rejected(_)
            | Self::Unsupported(_)
            | Self::ExecutableDenied
            | Self::CommandPermissionDenied { .. } => 126,
            _ => 125,
        }
    }
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(message) => write!(formatter, "job rejected: {message}"),
            Self::Unsupported(message) => write!(formatter, "execution unavailable: {message}"),
            Self::ExecutableNotFound => formatter.write_str("executable not found"),
            Self::ExecutableDenied => formatter.write_str("execution of the requested program is denied"),
            Self::CommandPermissionDenied { rule_index: Some(index) } => {
                write!(formatter, "command permission denied by exec_rules.denylist[{index}]")
            }
            Self::CommandPermissionDenied { rule_index: None } => {
                formatter.write_str("command permission denied by exec_rules.default")
            }
            Self::Io(error) | Self::InspectionCleanup(error) => error.fmt(formatter),
            Self::WorkerStopped => formatter.write_str("launcher thread has stopped"),
            Self::WaitTimeout => formatter.write_str("wait budget expired; job continues running"),
            Self::UnknownJob => formatter.write_str("unknown job or released job handle"),
            Self::WrongBackend => {
                formatter.write_str("job belongs to a different execution backend")
            }
            Self::InvalidTermination => {
                formatter.write_str("control-plane termination must be killed or revoked")
            }
            Self::RuntimeStopped => formatter.write_str("execution runtime has stopped"),
            Self::ShutdownFailed { jobs, collector_failed } => write!(
                formatter,
                "runtime shutdown could not confirm cleanup: jobs={jobs:?}, collector_failed={collector_failed}"
            ),
        }
    }
}

impl Error for ExecutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) | Self::InspectionCleanup(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ExecutionError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Scope is an explicit backend guarantee, not an inference from job completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum CleanupScope {
    ProcessTree,
    ProcessGroup,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CleanupReport {
    pub scope: CleanupScope,
    pub completed: bool,
}

/// Raw bytes accepted under the output budgets, before console transcoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutputUsage {
    pub stdout: u64,
    pub stderr: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobResult {
    pub id: JobId,
    pub pid: Option<u32>,
    pub generation: u64,
    pub profile_hash: String,
    pub reason: TerminationReason,
    pub exit_code: i32,
    #[serde(serialize_with = "serialize_output")]
    pub stdout: Vec<u8>,
    #[serde(serialize_with = "serialize_output")]
    pub stderr: Vec<u8>,
    #[serde(skip)]
    pub output_usage: OutputUsage,
    pub elapsed: Duration,
    pub preparation_duration: Duration,
    pub queue_duration: Duration,
    pub max_output_bytes: u64,
    /// False means an infrastructure failure prevented confirmation of full
    /// cleanup. A completed result must not imply that descendants were reaped.
    pub reaped: bool,
    pub cleanup: CleanupReport,
    pub state_history: Vec<JobState>,
    pub enforcement_installed: bool,
    pub workload_executed: bool,
    pub cgroup_stats: Option<serde_json::Value>,
    pub enforcement: PreparationReport,
    pub execution: serde_json::Value,
}

fn serialize_output<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&STANDARD.encode(bytes))
}

/// A prepared plan cannot be substituted across backend instances.
#[derive(Debug)]
pub struct PreparedJob {
    protected: bool,
    owner: u64,
    id: JobId,
    plan: Box<dyn PreparedTask>,
    generation: u64,
    document_hash: String,
    policy_hash: String,
    expansion: Option<Vec<ExpansionEntry>>,
    accepted: Instant,
    prepared: Instant,
    timeout: Option<Duration>,
    max_output_bytes: u64,
    stream_output: bool,
    interactive_stdio: bool,
}

impl PreparedJob {
    /// Effective timeout after applying the policy and job budgets.
    pub fn effective_timeout(&self) -> Option<Duration> {
        self.timeout
    }

    pub fn id(&self) -> JobId {
        self.id
    }
    pub fn state(&self) -> JobState {
        JobState::Prepared
    }
    pub fn enforcement_report(&self) -> &PreparationReport {
        self.plan.report()
    }
    pub fn policy_hash(&self) -> &str {
        &self.policy_hash
    }
    pub fn document_hash(&self) -> &str {
        &self.document_hash
    }
    /// The job's filesystem additions that the prepared plan really grants:
    /// the snapshot's `expansion()` minus grants the backend removed.
    pub fn expansion(&self) -> Option<&[ExpansionEntry]> {
        self.expansion.as_deref()
    }
    /// Abort before execution and report resource cleanup failures.
    pub fn discard(self) -> Result<(), ExecutionError> {
        self.plan.discard()
    }
}

/// Metadata from a policy inspection whose prepared resources have been discarded.
pub struct PreparationDiagnostics {
    pub job_id: JobId,
    pub policy_hash: String,
    pub enforcement: PreparationReport,
    pub expansion: Option<Vec<ExpansionEntry>>,
}

struct JobProgress {
    history: Vec<JobState>,
    result: Option<JobResult>,
}

struct JobShared {
    id: JobId,
    owner: u64,
    control: Arc<TaskControl>,
    progress: Mutex<JobProgress>,
    completed: Condvar,
}

impl JobShared {
    fn sync_running(&self, progress: &mut JobProgress) {
        if self.control.started_pid().is_some()
            && progress.history.last() == Some(&JobState::Prepared)
        {
            progress.history.push(JobState::Running);
        }
    }
}

#[derive(Clone)]
pub struct JobHandle {
    shared: Arc<JobShared>,
}

impl fmt::Debug for JobHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JobHandle")
            .field("id", &self.id())
            .field("pid", &self.pid())
            .field("state", &self.state())
            .finish()
    }
}

impl JobHandle {
    pub fn id(&self) -> JobId {
        self.shared.id
    }
    pub fn pid(&self) -> Option<u32> {
        self.shared.control.started_pid()
    }
    /// The interactive terminal the backend attached, if the job is one.
    pub fn terminal(&self) -> Option<Arc<dyn super::backend::JobTerminal>> {
        self.shared.control.terminal()
    }
    pub fn state(&self) -> JobState {
        let mut progress = lock(&self.shared.progress);
        self.shared.sync_running(&mut progress);
        *progress
            .history
            .last()
            .expect("job always has accepted state")
    }
    pub fn history(&self) -> Vec<JobState> {
        let mut progress = lock(&self.shared.progress);
        self.shared.sync_running(&mut progress);
        progress.history.clone()
    }
    pub fn result(&self) -> Option<JobResult> {
        lock(&self.shared.progress).result.clone()
    }
    /// Forward a supported control signal through this job's owning launcher.
    pub fn signal(&self, signal: TaskSignal) -> Result<(), ExecutionError> {
        let progress = lock(&self.shared.progress);
        if progress.result.is_some() {
            return Err(ExecutionError::UnknownJob);
        }
        self.shared.control.request_signal(signal);
        Ok(())
    }
}

pub trait ExecutionBackend: Send + Sync {
    fn prepare(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError>;
    fn execute(&self, job: PreparedJob) -> Result<JobHandle, ExecutionError>;
    /// This is a waiting budget. Expiry does not change the job deadline.
    fn wait(&self, job: &JobHandle, timeout: Duration) -> Result<JobResult, ExecutionError>;
    fn terminate(&self, job_id: JobId, reason: TerminationReason) -> Result<(), ExecutionError>;
}

pub struct Runtime {
    owner: u64,
    backends: BackendRegistry,
    jobs: Mutex<HashMap<JobId, Weak<JobShared>>>,
    collectors: Mutex<Vec<JoinHandle<()>>>,
    failed_jobs: Arc<Mutex<Vec<JobId>>>,
    collector_failed: AtomicBool,
}

struct Admission<'a> {
    backend: &'a dyn Backend,
    timeout: Option<Duration>,
    max_output_bytes: u64,
}

#[derive(Clone, Copy)]
enum PreparationPurpose {
    Execution,
    Protected,
    Inspection,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[allow(deprecated)] // Keep compatibility with the declared Rust 1.85 MSRV.
fn next_id() -> Result<u64, ExecutionError> {
    NEXT_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| ExecutionError::RuntimeStopped)
}

impl Runtime {
    pub fn new(backends: BackendRegistry) -> Result<Self, ExecutionError> {
        Ok(Self {
            owner: next_id()?,
            backends,
            jobs: Mutex::new(HashMap::new()),
            collectors: Mutex::new(Vec::new()),
            failed_jobs: Arc::new(Mutex::new(Vec::new())),
            collector_failed: AtomicBool::new(false),
        })
    }

    fn wait_inner(
        &self,
        job: &JobHandle,
        timeout: Option<Duration>,
    ) -> Result<JobResult, ExecutionError> {
        if job.shared.owner != self.owner {
            return Err(ExecutionError::WrongBackend);
        }
        let deadline = timeout
            .map(|timeout| {
                Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| ExecutionError::Rejected("wait budget overflows clock".into()))
            })
            .transpose()?;
        let mut progress = lock(&job.shared.progress);
        loop {
            job.shared.sync_running(&mut progress);
            if let Some(result) = &progress.result {
                return Ok(result.clone());
            }
            if let Some(deadline) = deadline {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(ExecutionError::WaitTimeout);
                };
                let (next, _) = job
                    .shared
                    .completed
                    .wait_timeout(progress, remaining)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                progress = next;
            } else {
                progress = job
                    .shared
                    .completed
                    .wait(progress)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
    }

    pub fn run(&self, job: JobSpec) -> Result<JobResult, ExecutionError> {
        let prepared = self.prepare(&job)?;
        let handle = self.execute(prepared)?;
        self.wait_inner(&handle, None)
    }

    /// Exercise backend preparation for an internal placeholder and release its
    /// resources. The caller only receives metadata, never an executable plan.
    pub fn inspect_policy(
        &self,
        snapshot: Arc<PolicySnapshot>,
    ) -> Result<PreparationDiagnostics, ExecutionError> {
        let program = OsString::from(snapshot.declaration().preparation_entry());
        let job = JobSpec::new(snapshot, [program]);
        let PreparedJob {
            id,
            plan,
            policy_hash,
            expansion,
            ..
        } = self.prepare_job(&job, PreparationPurpose::Inspection)?;
        let enforcement = plan.report().clone();
        plan.discard()
            .map_err(|error| ExecutionError::InspectionCleanup(io::Error::other(error)))?;
        Ok(PreparationDiagnostics {
            job_id: id,
            policy_hash,
            enforcement,
            expansion,
        })
    }

    pub fn backends(&self) -> &BackendRegistry {
        &self.backends
    }

    pub fn shutdown(self) -> Result<(), ExecutionError> {
        self.stop_collectors()
    }

    pub fn signal(&self, handle: &JobHandle, signal: TaskSignal) -> Result<(), ExecutionError> {
        if handle.shared.owner != self.owner {
            return Err(ExecutionError::WrongBackend);
        }
        handle.signal(signal)
    }

    fn stop_collectors(&self) -> Result<(), ExecutionError> {
        for shared in lock(&self.jobs).values().filter_map(Weak::upgrade) {
            shared.control.request_stop(TaskStop::Killed);
        }
        let mut failed = self.collector_failed.load(Ordering::Acquire);
        for collector in lock(&self.collectors).drain(..) {
            failed |= collector.join().is_err();
        }
        self.collector_failed.store(failed, Ordering::Release);
        let jobs = lock(&self.failed_jobs).clone();
        if failed || !jobs.is_empty() {
            Err(ExecutionError::ShutdownFailed {
                jobs,
                collector_failed: failed,
            })
        } else {
            Ok(())
        }
    }

    /// Reuse the execution checks without creating a plan, allocating an ID
    /// or launching a network helper. Preparation repeats them after IPC.
    pub(crate) fn credential_backend(&self, job: &JobSpec) -> Result<&'static str, ExecutionError> {
        let admitted = self.admit(job, PreparationPurpose::Protected, Instant::now())?;
        admitted.backend.preflight_credentials(job)?;
        Ok(admitted.backend.descriptor().id)
    }

    pub(crate) fn prepare_protected(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError> {
        self.prepare_job(job, PreparationPurpose::Protected)
    }

    fn admit(
        &self,
        job: &JobSpec,
        purpose: PreparationPurpose,
        accepted: Instant,
    ) -> Result<Admission<'_>, ExecutionError> {
        job.resources.validate()?;
        if job.pool.is_some() {
            return Err(ExecutionError::Unsupported(
                "reusable worker pools are deferred".into(),
            ));
        }
        match &job.python {
            Some(_) if !job.argv.is_empty() => {
                return Err(ExecutionError::Rejected(
                    "argv and Python task are mutually exclusive".into(),
                ));
            }
            None if job.argv.first().is_none_or(|program| program.is_empty()) => {
                return Err(ExecutionError::Rejected("executable is required".into()));
            }
            _ => {}
        }
        let limits = job.snapshot.limits();
        let timeout = narrow(
            job.timeout,
            limits.timeout_ms().map(Duration::from_millis),
            "resources.wall_time",
        )?;
        if timeout.is_some_and(|value| value.is_zero() || accepted.checked_add(value).is_none()) {
            return Err(ExecutionError::Rejected(
                "timeout must be positive and fit the monotonic clock".into(),
            ));
        }
        let declaration = job.snapshot.declaration();
        let legacy = declaration.runtime.backend == hypershell_policy::v1::WINDOWS_LEGACY_BACKEND;
        #[cfg(windows)]
        if job.forward_output.is_some()
            && (!legacy
                || job.stream_output
                || job.interactive_stdio
                || matches!(purpose, PreparationPurpose::Protected))
        {
            return Err(ExecutionError::Unsupported(
                "forward output requires a non-interactive Windows Legacy job without replay"
                    .into(),
            ));
        }
        let mxc = declaration.runtime.backend == "windows.mxc";
        let windows_terminal = (legacy || mxc) && job.interactive_stdio;
        let unbounded_mxc_stream = mxc && declaration.resources.output_budget().is_none();
        let policy_output = if legacy || unbounded_mxc_stream {
            declaration.resources.output_budget()
        } else {
            limits.max_output_bytes()
        };
        let max_output_bytes =
            match narrow(job.max_output_bytes, policy_output, "max_output_bytes")? {
                None if windows_terminal => 0,
                None if !legacy => DEFAULT_MAX_OUTPUT_BYTES,
                // Inspection never launches a workload or allocates output history.
                None if matches!(purpose, PreparationPurpose::Inspection) => 0,
                #[cfg(windows)]
                None if job.forward_output.is_some() => 0,
                None => {
                    return Err(ExecutionError::Rejected(
                        "unlimited output requires an interactive Windows terminal or windows.legacy forward delivery".into(),
                    ))
                }
                Some(bytes) => bytes,
            };
        if job.max_output_bytes == Some(0) || usize::try_from(max_output_bytes).is_err() {
            return Err(ExecutionError::Rejected(
                "output budget must be positive and fit usize".into(),
            ));
        }
        if let (
            PreparationPurpose::Execution | PreparationPurpose::Protected,
            None,
            Some(exec_rules),
        ) = (purpose, &job.python, &declaration.exec_rules)
        {
            let decision = exec_rules.evaluate(&job.argv);
            if decision.action == Action::Deny {
                let rule_index = match decision.source {
                    RuleSource::Deny(index) => Some(index),
                    _ => None,
                };
                return Err(ExecutionError::CommandPermissionDenied { rule_index });
            }
        }
        let backend = self
            .backends
            .select_for_policy(&job.snapshot)
            .map_err(ExecutionError::Unsupported)?;
        let descriptor = backend.descriptor();
        if matches!(purpose, PreparationPurpose::Protected)
            && descriptor.id != job.snapshot.backend()
        {
            return Err(ExecutionError::WrongBackend);
        }
        if job.stream_output && (job.interactive_stdio || !backend.supports_output_streaming()) {
            return Err(ExecutionError::Unsupported(format!(
                "{} cannot stream output for this job",
                descriptor.id
            )));
        }
        if let Some(field) = declaration.unsupported_operation(descriptor.id) {
            return Err(ExecutionError::Unsupported(format!(
                "{} cannot enforce {field}",
                descriptor.id
            )));
        }
        Ok(Admission {
            backend,
            timeout,
            max_output_bytes,
        })
    }

    fn prepare_job(
        &self,
        job: &JobSpec,
        purpose: PreparationPurpose,
    ) -> Result<PreparedJob, ExecutionError> {
        let accepted = Instant::now();
        let Admission {
            backend,
            timeout,
            max_output_bytes,
        } = self.admit(job, purpose, accepted)?;
        let descriptor = backend.descriptor();
        let id = JobId(next_id()?);
        let plan = match purpose {
            PreparationPurpose::Inspection => backend.prepare_inspection(job)?,
            PreparationPurpose::Execution | PreparationPurpose::Protected => {
                backend.prepare(job)?
            }
        };
        let report = plan.report();
        if report.backend != descriptor.id || report.cleanup_scope != descriptor.cleanup_scope {
            plan.discard()?;
            return Err(ExecutionError::Rejected(
                "prepared plan does not match the selected backend".into(),
            ));
        }
        if let Some(missing) = required_controls(&job.snapshot).iter().find(|name| {
            !report
                .controls
                .get(name.as_str())
                .is_some_and(|state| state.satisfies())
        }) {
            plan.discard()?;
            return Err(ExecutionError::Unsupported(format!(
                "prepared plan cannot enforce required control {missing}"
            )));
        }
        let policy_hash = job
            .snapshot
            .effective_hash(descriptor.id, plan.effective_policy());
        // Report only additions the backend kept: MXC glob denies, for one,
        // remove the grants they cover while preparing.
        let removed = plan.removed_grants();
        let expansion = job
            .snapshot
            .expansion()
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| !removed.contains(&entry.path))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .filter(|entries| !entries.is_empty());
        Ok(PreparedJob {
            protected: matches!(purpose, PreparationPurpose::Protected),
            owner: self.owner,
            id,
            plan,
            generation: job.snapshot.generation(),
            document_hash: job.snapshot.document_hash().to_owned(),
            policy_hash,
            expansion,
            accepted,
            prepared: Instant::now(),
            timeout,
            max_output_bytes,
            stream_output: job.stream_output,
            interactive_stdio: job.interactive_stdio,
        })
    }
}

impl ExecutionBackend for Runtime {
    fn prepare(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError> {
        self.prepare_job(job, PreparationPurpose::Execution)
    }

    fn execute(&self, job: PreparedJob) -> Result<JobHandle, ExecutionError> {
        if job.owner != self.owner {
            return Err(ExecutionError::WrongBackend);
        }
        let mut control = TaskControl::new(
            job.timeout,
            job.max_output_bytes as usize,
            job.interactive_stdio,
        );
        if job.stream_output {
            control.output = Some(Box::default());
        }
        let shared = Arc::new(JobShared {
            id: job.id,
            owner: self.owner,
            control: Arc::new(control),
            progress: Mutex::new(JobProgress {
                history: vec![JobState::Accepted, JobState::Prepared],
                result: None,
            }),
            completed: Condvar::new(),
        });
        let mut jobs = lock(&self.jobs);
        jobs.retain(|_, shared| shared.strong_count() > 0);
        jobs.insert(job.id, Arc::downgrade(&shared));
        drop(jobs);
        let collector_shared = Arc::clone(&shared);
        let failed_jobs = Arc::clone(&self.failed_jobs);
        let collector = thread::Builder::new()
            .name(format!("hypershell-job-{}", job.id))
            .spawn(move || collect(collector_shared, job, failed_jobs))?;
        let mut collectors = lock(&self.collectors);
        let mut index = 0;
        while index < collectors.len() {
            if collectors[index].is_finished() {
                // The launcher boundary catches unwind so infrastructure
                // failures are delivered as results to waiting callers.
                if collectors.swap_remove(index).join().is_err() {
                    self.collector_failed.store(true, Ordering::Release);
                }
            } else {
                index += 1;
            }
        }
        collectors.push(collector);
        Ok(JobHandle { shared })
    }

    fn wait(&self, job: &JobHandle, timeout: Duration) -> Result<JobResult, ExecutionError> {
        self.wait_inner(job, Some(timeout))
    }

    fn terminate(&self, job_id: JobId, reason: TerminationReason) -> Result<(), ExecutionError> {
        let reason = match reason {
            TerminationReason::Killed => TaskStop::Killed,
            TerminationReason::Revoked => TaskStop::Revoked,
            _ => return Err(ExecutionError::InvalidTermination),
        };
        let shared = lock(&self.jobs)
            .get(&job_id)
            .and_then(Weak::upgrade)
            .ok_or(ExecutionError::UnknownJob)?;
        if lock(&shared.progress).result.is_none() {
            shared.control.request_stop(reason);
        }
        Ok(())
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // Drop cannot return a diagnostic; explicit shutdown reports failures.
        let _ = self.stop_collectors();
    }
}

fn collect(shared: Arc<JobShared>, job: PreparedJob, failed_jobs: Arc<Mutex<Vec<JobId>>>) {
    let scope = job.plan.report().cleanup_scope;
    let mut enforcement = job.plan.report().clone();
    let begin = Instant::now();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        job.plan.execute(Arc::clone(&shared.control))
    }))
    .unwrap_or(Err(ExecutionError::WorkerStopped));
    let mut outcome = result.unwrap_or_else(|error| TaskOutcome {
        pid: shared.control.started_pid(),
        reason: TerminationReason::RuntimeError {
            message: error.to_string(),
        },
        exit_code: error.exit_code(),
        stdout: Vec::new(),
        stderr: Vec::new(),
        elapsed: begin.elapsed(),
        queue_duration: Duration::ZERO,
        cleanup_completed: false,
        details: serde_json::Value::Null,
    });
    let reaped = outcome.cleanup_completed && scope == CleanupScope::ProcessTree;
    if !outcome.cleanup_completed {
        lock(&failed_jobs).push(job.id);
    }
    let mut progress = lock(&shared.progress);
    // Switch readers to the final result under the same lock that publishes it.
    if let Some(output) = &shared.control.output {
        output.finish(&mut outcome);
    }
    // Discard protected data before publishing or retaining a completed job.
    if job.protected {
        outcome.stdout = Vec::new();
        outcome.stderr = Vec::new();
        outcome.details = serde_json::Value::Null;
        enforcement.details = serde_json::Value::Null;
        match &mut outcome.reason {
            TerminationReason::RuntimeError { message } => *message = "protected job failed".into(),
            TerminationReason::Denied { mechanism } => *mechanism = "policy".into(),
            _ => {}
        }
    }
    shared.sync_running(&mut progress);
    record_terminal(&mut progress.history, &outcome.reason, reaped);
    let output_usage = if job.protected {
        OutputUsage::default()
    } else {
        shared.control.output_usage(&outcome)
    };
    progress.result = Some(JobResult {
        id: job.id,
        pid: outcome.pid,
        generation: job.generation,
        profile_hash: job.policy_hash,
        exit_code: outcome.exit_code,
        reason: outcome.reason,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        output_usage,
        elapsed: outcome.elapsed,
        preparation_duration: job.prepared.duration_since(job.accepted),
        queue_duration: outcome.queue_duration,
        max_output_bytes: job.max_output_bytes,
        reaped,
        cleanup: CleanupReport {
            scope,
            completed: outcome.cleanup_completed,
        },
        state_history: progress.history.clone(),
        enforcement_installed: shared.control.started_pid().is_some(),
        workload_executed: shared.control.started_pid().is_some(),
        cgroup_stats: outcome
            .details
            .get("cgroup_stats")
            .cloned()
            .filter(|value| !value.is_null()),
        enforcement,
        execution: outcome.details,
    });
    shared.completed.notify_all();
}

fn record_terminal(history: &mut Vec<JobState>, reason: &TerminationReason, reaped: bool) {
    history.push(reason.state());
    if reaped {
        history.push(JobState::Reaped);
    }
}

fn narrow<T: Ord + Copy>(
    requested: Option<T>,
    policy: Option<T>,
    field: &str,
) -> Result<Option<T>, ExecutionError> {
    match (requested, policy) {
        (Some(requested), Some(policy)) if requested > policy => Err(ExecutionError::Rejected(
            format!("job {field} would broaden the policy limit"),
        )),
        (Some(value), _) | (None, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::TerminationReason;

    #[test]
    fn lifecycle_exit_codes_match_the_documented_contract() {
        assert_eq!(
            TerminationReason::Exited { code: 0 }.lifecycle_exit_code(),
            0
        );
        assert_eq!(
            TerminationReason::Exited { code: 42 }.lifecycle_exit_code(),
            42
        );
        assert_eq!(TerminationReason::Timeout.lifecycle_exit_code(), 124);
        assert_eq!(TerminationReason::Killed.lifecycle_exit_code(), 137);
        assert_eq!(TerminationReason::Revoked.lifecycle_exit_code(), 137);

        for reason in [
            TerminationReason::CpuLimit,
            TerminationReason::Oom,
            TerminationReason::OutputLimit,
            TerminationReason::RuntimeError {
                message: "launcher failed".into(),
            },
            TerminationReason::Denied {
                mechanism: "policy".into(),
            },
        ] {
            assert_eq!(reason.lifecycle_exit_code(), 125, "{reason:?}");
        }
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    #[test]
    fn defaults_and_validation() {
        let mut j = JobResourceLimits::default();
        let r = j.resolve().unwrap();
        assert_eq!(
            (r.max_memory_bytes, r.max_cpu_percent, r.max_processes),
            (2 << 30, 50, 128)
        );
        for v in [0, 1, 100, 101] {
            j.max_cpu_percent = Some(v);
            assert_eq!(j.validate().is_ok(), matches!(v, 1 | 100));
        }
        j.max_cpu_percent = None;
        for v in [0, u32::MAX as u64] {
            j.max_processes = Some(v);
            assert!(j.validate().is_err());
        }
        j.max_processes = None;
        j.max_memory_bytes = Some(0);
        assert!(j.validate().is_err());
    }
}
