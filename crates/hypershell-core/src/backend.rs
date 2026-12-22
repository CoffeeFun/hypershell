//! Contract between the controller and an injected native execution backend.

use crate::execution::{CleanupScope, ExecutionError, JobSpec, TerminationReason};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::{self, Debug},
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicU32, AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    Process,
    GuestKernel,
}

/// Control a backend reports when it enforces per-job filesystem additions
/// (`add_read_only`/`add_read_write`), including read-only carve-outs nested
/// in added writable grants. A backend that omits it (e.g. a future non-PSEC
/// Windows backend) never receives a job with additions.
pub const EXPANSION_CONTROL: &str = "filesystem.expansion";

/// Profile-required controls, plus [`EXPANSION_CONTROL`] for a job whose
/// restrictions add filesystem grants.
pub(crate) fn required_controls(policy: &crate::policy::PolicySnapshot) -> Vec<String> {
    let mut controls = policy.declaration().runtime.required_controls.clone();
    if policy.expansion().is_some() {
        controls.push(EXPANSION_CONTROL.to_owned());
    }
    controls
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BackendDescriptor {
    pub id: &'static str,
    pub boundary: Boundary,
    pub cleanup_scope: CleanupScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlSupport {
    Native,
    Equivalent,
    Partial,
    Unsupported,
    NotApplicable,
}

impl ControlSupport {
    pub(crate) fn satisfies(self) -> bool {
        matches!(self, Self::Native | Self::Equivalent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_bytes_count_toward_limits_without_a_local_copy() {
        let mut task = TaskControl::new(None, 10, false);
        let mut ordinary = CapturedStream::default();
        ordinary.append(Some(&task), OutputStream::Stdout, b"abc");
        assert_eq!(ordinary.len(), 3);
        assert_eq!(ordinary.take_local(), b"abc");

        task.output = Some(Box::default());
        let mut streamed = CapturedStream::default();
        streamed.append(Some(&task), OutputStream::Stdout, b"abc");
        streamed.append(Some(&task), OutputStream::Stdout, b"de");
        assert_eq!(streamed.len(), 5);
        assert_eq!(streamed.take_local().capacity(), 0);
    }

    #[test]
    fn ready_stdout_line_is_published_once() {
        let task = TaskControl::new(None, 10, false);
        task.publish_ready_stdout_line(b"first".to_vec());
        task.publish_ready_stdout_line(b"second".to_vec());
        assert_eq!(
            task.take_ready_stdout_line().as_deref(),
            Some(&b"first"[..])
        );
        assert_eq!(task.take_ready_stdout_line(), None);
        task.publish_ready_stdout_line(b"late".to_vec());
        assert_eq!(task.take_ready_stdout_line(), None);
    }

    struct Fake {
        descriptor: BackendDescriptor,
        filesystem: ControlSupport,
        blocked: bool,
    }

    impl Backend for Fake {
        fn descriptor(&self) -> BackendDescriptor {
            self.descriptor
        }

        fn probe(&self) -> Result<BackendProbe, ExecutionError> {
            Ok(BackendProbe {
                controls: [("filesystem".into(), self.filesystem)].into(),
                blockers: self
                    .blocked
                    .then(|| "mechanism unavailable".into())
                    .into_iter()
                    .collect(),
                details: Value::Null,
            })
        }

        fn prepare(&self, _: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
            unreachable!("candidate selection must not prepare an execution")
        }
    }

    fn backend(
        id: &'static str,
        boundary: Boundary,
        filesystem: ControlSupport,
    ) -> Arc<dyn Backend> {
        Arc::new(Fake {
            descriptor: BackendDescriptor {
                id,
                boundary,
                cleanup_scope: CleanupScope::ProcessTree,
            },
            filesystem,
            blocked: false,
        })
    }

    #[test]
    fn preferences_cannot_bypass_boundary_or_control_support() {
        let registry = BackendRegistry::new(vec![
            backend("first", Boundary::Process, ControlSupport::Native),
            backend("second", Boundary::GuestKernel, ControlSupport::Partial),
            backend("third", Boundary::GuestKernel, ControlSupport::Equivalent),
        ])
        .unwrap();
        let preferred = ["first".into(), "second".into()];
        let required = ["filesystem".into()];
        assert_eq!(
            registry
                .select("auto", &preferred, Boundary::GuestKernel, &required)
                .unwrap()
                .descriptor()
                .id,
            "third"
        );
        assert!(registry
            .select("second", &[], Boundary::Process, &required)
            .is_err());
        assert!(registry
            .select("missing", &[], Boundary::Process, &required)
            .is_err());
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendProbe {
    pub controls: BTreeMap<String, ControlSupport>,
    pub blockers: Vec<String>,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreparationReport {
    pub backend: &'static str,
    pub cleanup_scope: CleanupScope,
    pub controls: BTreeMap<String, ControlSupport>,
    pub details: Value,
}

impl PreparationReport {
    /// Resource evidence for a caller that has confirmed workload exec.
    pub fn resource_setup_after_exec(&self) -> Option<Value> {
        let mut setup = self.details.get("resource_setup")?.clone();
        if let Some(limit) = setup["requested_limits"]["open_files_max"].as_u64() {
            setup["installed_limits"]["open_files_max"] = limit.into();
        }
        Some(setup)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum Stage {
    ParentDeathSignal,
    ParentCheck,
    Chdir,
    NoNewPrivs,
    Landlock,
    Seccomp,
    Ready,
    Go,
    CloseFds,
    Exec,
    CgroupAttach,
    Protocol,
    Signals,
    ProcessGroup,
    Stdio,
    Namespace,
    ScriptPath,
    Credentials,
    Capabilities,
    ResourceLimits,
    ProcfsMount,
}

pub trait Backend: Send + Sync {
    fn descriptor(&self) -> BackendDescriptor;
    /// Whether captured tasks publish retained stdout and stderr during execution.
    fn supports_output_streaming(&self) -> bool {
        false
    }
    /// Whether a job may publish one bounded stdout line before the payload exits.
    fn supports_ready_stdout_line(&self) -> bool {
        false
    }
    fn probe(&self) -> Result<BackendProbe, ExecutionError>;
    /// Resource prerequisites may depend on a validated policy, never Job overrides.
    fn probe_for_policy(
        &self,
        _policy: &crate::policy::PolicySnapshot,
    ) -> Result<BackendProbe, ExecutionError> {
        self.probe()
    }
    /// Check backend restrictions before a credential is requested, without
    /// creating a plan or relying on the grant. Backends must opt in.
    fn preflight_credentials(&self, _job: &JobSpec) -> Result<(), ExecutionError> {
        Err(ExecutionError::WrongBackend)
    }
    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError>;
}

/// A successful prepare returns a handle that owns the backend's native state.
/// It is consumed by launch or discarded with an observable cleanup result.
pub trait PreparedTask: Send + Debug {
    fn report(&self) -> &PreparationReport;
    fn effective_policy(&self) -> &Value;
    /// Snapshot grants (exact `fs()` paths) the backend left out of the
    /// launched policy, such as grants a Windows MXC glob deny covers.
    fn removed_grants(&self) -> &[PathBuf] {
        &[]
    }
    fn execute(self: Box<Self>, control: Arc<TaskControl>) -> Result<TaskOutcome, ExecutionError>;
    fn discard(self: Box<Self>) -> Result<(), ExecutionError>;
}

#[derive(Debug)]
pub struct TaskOutcome {
    pub pid: Option<u32>,
    pub reason: TerminationReason,
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed: Duration,
    pub queue_duration: Duration,
    pub cleanup_completed: bool,
    pub details: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskSignal {
    Interrupt,
    Terminate,
    WindowChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStop {
    Killed,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Per-pipe accounting after the backend applies its stream and combined limits.
/// Streaming jobs retain their bytes in LiveOutput until the result is sealed.
#[derive(Default)]
pub struct CapturedStream {
    local: Vec<u8>,
    published: usize,
}

impl CapturedStream {
    pub fn append(&mut self, task: Option<&TaskControl>, stream: OutputStream, bytes: &[u8]) {
        if let Some(control) = task {
            if let Some(output) = &control.output {
                self.published += output.publish(stream, bytes, control.output_limit);
                return;
            }
        }
        self.local.extend_from_slice(bytes);
    }

    pub fn len(&self) -> usize {
        self.local.len() + self.published
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Streaming jobs leave these vectors empty. The core moves their buffers
    /// into TaskOutcome when it seals the live output.
    pub fn take_local(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.local)
    }
}

/// Parent-side handle to the job's interactive terminal. The backend
/// allocates a PTY for terminal jobs, gives the payload its slave as a
/// controlling terminal, and publishes this handle so the caller can
/// forward keyboard input and mirror output while the job runs.
pub trait JobTerminal: Send + Sync + fmt::Debug {
    /// Forward caller keyboard input into the terminal.
    fn write_input(&self, bytes: &[u8]) -> io::Result<usize>;
    /// Drain output mirrored from the terminal since the last call.
    fn take_output(&self) -> Vec<u8>;
    /// Match the terminal window to the caller's window.
    fn resize(&self, rows: u16, cols: u16) -> io::Result<()>;
}

/// Shared state for an opaque task, with semantic signals instead of native
/// integers or descriptors. The backend publishes the PID after installation.
pub struct TaskControl {
    timeout: Option<Duration>,
    output_limit: usize,
    interactive_stdio: bool,
    ready_stdout_line: bool,
    stop: AtomicU8,
    signals: AtomicU8,
    pid: AtomicU32,
    terminal: Mutex<Option<Arc<dyn JobTerminal>>>,
    ready_line: Mutex<ReadyLine>,
    pub(crate) output: Option<Box<crate::execution::LiveOutput>>,
}

enum ReadyLine {
    Pending,
    Published(Vec<u8>),
    Consumed,
}

impl fmt::Debug for TaskControl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TaskControl")
            .field("timeout", &self.timeout)
            .field("output_limit", &self.output_limit)
            .field("interactive_stdio", &self.interactive_stdio)
            .field("ready_stdout_line", &self.ready_stdout_line)
            .field("has_terminal", &self.terminal.lock().is_ok())
            .finish_non_exhaustive()
    }
}

impl TaskControl {
    pub fn new(timeout: Option<Duration>, output_limit: usize, interactive_stdio: bool) -> Self {
        Self {
            timeout,
            output_limit,
            interactive_stdio,
            ready_stdout_line: false,
            stop: AtomicU8::new(0),
            signals: AtomicU8::new(0),
            pid: AtomicU32::new(0),
            terminal: Mutex::new(None),
            ready_line: Mutex::new(ReadyLine::Pending),
            output: None,
        }
    }

    pub fn request_ready_stdout_line(&mut self) {
        self.ready_stdout_line = true;
    }

    pub fn ready_stdout_line(&self) -> bool {
        self.ready_stdout_line
    }

    /// Publish the one-shot ready line. Later calls are ignored.
    pub fn publish_ready_stdout_line(&self, line: Vec<u8>) {
        let mut slot = self
            .ready_line
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if matches!(*slot, ReadyLine::Pending) {
            *slot = ReadyLine::Published(line);
        }
    }

    pub fn take_ready_stdout_line(&self) -> Option<Vec<u8>> {
        let mut slot = self
            .ready_line
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let ReadyLine::Published(line) = &mut *slot {
            let value = std::mem::take(line);
            *slot = ReadyLine::Consumed;
            Some(value)
        } else {
            None
        }
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    pub fn output_limit(&self) -> usize {
        self.output_limit
    }

    /// The caller asked for an interactive terminal job.
    pub fn interactive_stdio(&self) -> bool {
        self.interactive_stdio
    }

    /// The backend installs the terminal handle once its PTY is claimed.
    pub fn attach_terminal(&self, terminal: Arc<dyn JobTerminal>) {
        *self
            .terminal
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(terminal);
    }

    /// The interactive terminal for this job, if the backend attached one.
    pub fn terminal(&self) -> Option<Arc<dyn JobTerminal>> {
        self.terminal
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn request_stop(&self, reason: TaskStop) {
        let value = match reason {
            TaskStop::Killed => 1,
            TaskStop::Revoked => 2,
        };
        let _ = self
            .stop
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn stop_reason(&self) -> Option<TaskStop> {
        match self.stop.load(Ordering::Acquire) {
            1 => Some(TaskStop::Killed),
            2 => Some(TaskStop::Revoked),
            _ => None,
        }
    }

    pub fn request_signal(&self, signal: TaskSignal) {
        let bit = match signal {
            TaskSignal::Interrupt => 1,
            TaskSignal::Terminate => 2,
            TaskSignal::WindowChanged => 4,
        };
        self.signals.fetch_or(bit, Ordering::Release);
    }

    pub fn take_signals(&self) -> impl Iterator<Item = TaskSignal> {
        let pending = self.signals.swap(0, Ordering::AcqRel);
        [
            (1, TaskSignal::Interrupt),
            (2, TaskSignal::Terminate),
            (4, TaskSignal::WindowChanged),
        ]
        .into_iter()
        .filter_map(move |(bit, signal)| (pending & bit != 0).then_some(signal))
    }

    pub fn mark_started(&self, pid: u32) {
        self.pid.store(pid, Ordering::Release);
    }

    pub fn started_pid(&self) -> Option<u32> {
        let pid = self.pid.load(Ordering::Acquire);
        (pid != 0).then_some(pid)
    }
}

/// Only the application supplies concrete implementations. Candidate order is
/// stable and policy preferences never override the boundary or control gate.
#[derive(Default, Clone)]
pub struct BackendRegistry {
    backends: Vec<Arc<dyn Backend>>,
}

impl BackendRegistry {
    pub fn new(backends: Vec<Arc<dyn Backend>>) -> Result<Self, String> {
        for (index, backend) in backends.iter().enumerate() {
            let id = backend.descriptor().id;
            if backends[..index]
                .iter()
                .any(|entry| entry.descriptor().id == id)
            {
                return Err(format!("duplicate backend {id}"));
            }
        }
        Ok(Self { backends })
    }

    pub fn select(
        &self,
        requested: &str,
        preferences: &[String],
        boundary: Boundary,
        required_controls: &[String],
    ) -> Result<&dyn Backend, String> {
        self.select_impl(requested, preferences, boundary, required_controls, None)
    }

    pub fn select_for_policy(
        &self,
        policy: &crate::policy::PolicySnapshot,
    ) -> Result<&dyn Backend, String> {
        let runtime = &policy.declaration().runtime;
        let boundary = if runtime.minimum_boundary == "guest_kernel" {
            Boundary::GuestKernel
        } else {
            Boundary::Process
        };
        self.select_impl(
            &runtime.backend,
            &runtime.preferred_backends,
            boundary,
            &required_controls(policy),
            Some(policy),
        )
    }

    fn select_impl(
        &self,
        requested: &str,
        preferences: &[String],
        boundary: Boundary,
        required_controls: &[String],
        policy: Option<&crate::policy::PolicySnapshot>,
    ) -> Result<&dyn Backend, String> {
        let mut candidates: Vec<_> = self
            .backends
            .iter()
            .filter(|backend| requested == "auto" || backend.descriptor().id == requested)
            .collect();
        candidates.sort_by_key(|backend| {
            preferences
                .iter()
                .position(|id| id == backend.descriptor().id)
                .unwrap_or(usize::MAX)
        });
        let mut reasons = Vec::new();
        for backend in candidates {
            let descriptor = backend.descriptor();
            if descriptor.boundary < boundary {
                reasons.push(format!(
                    "{} cannot meet the {boundary:?} boundary",
                    descriptor.id
                ));
                continue;
            }
            let probe = match policy.map_or_else(
                || backend.probe(),
                |policy| backend.probe_for_policy(policy),
            ) {
                Ok(probe) => probe,
                Err(error) => {
                    reasons.push(format!("{} probe failed: {error}", descriptor.id));
                    continue;
                }
            };
            if !probe.blockers.is_empty() {
                reasons.push(format!("{}: {}", descriptor.id, probe.blockers.join(", ")));
                continue;
            }
            let missing: Vec<_> = required_controls
                .iter()
                .filter(|name| {
                    !probe
                        .controls
                        .get(name.as_str())
                        .is_some_and(|state| state.satisfies())
                })
                .collect();
            if missing.is_empty() {
                return Ok(backend.as_ref());
            }
            reasons.push(format!("{} cannot enforce {missing:?}", descriptor.id));
        }
        if reasons.is_empty() {
            reasons.push(format!("backend {requested} is not available"));
        }
        Err(reasons.join("; "))
    }
}
