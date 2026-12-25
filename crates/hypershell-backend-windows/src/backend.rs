use crate::network_plan::{self, LaunchNetwork, NetworkMode};
use crate::peer::GatewayJob;
use hypershell_gateway::managed_proxy::NetworkError;

use super::{
    capabilities,
    compatibility::{LEGACY_BLOCKER, LEGACY_RUNTIME_BLOCKER},
    deny_glob,
    job::Job,
    launcher, probe_request,
    terminal::Terminal,
    LaunchRequest,
};
use hypershell_core::{
    backend::{
        Backend, BackendDescriptor, BackendProbe, Boundary, CapturedStream, ControlSupport,
        OutputStream, PreparationReport, PreparedTask, TaskControl, TaskOutcome, TaskStop,
        EXPANSION_CONTROL,
    },
    execution::{CleanupScope, ExecutionError, JobSpec, TerminationReason},
    policy::v1::{
        WINDOWS_LEGACY_BACKEND, WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL,
        WINDOWS_LEGACY_WORKSPACE_CONTROL,
    },
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs, io,
    io::Read,
    os::windows::io::AsRawHandle,
    path::{Component, Path, PathBuf, Prefix},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const ID: &str = "windows.mxc";
const SCOPE: CleanupScope = CleanupScope::ProcessTree;

static NEXT_JOB_ID: AtomicUsize = AtomicUsize::new(1);

fn network_error(error: NetworkError) -> ExecutionError {
    match error {
        NetworkError::Io(e) => ExecutionError::Io(e),
        e => ExecutionError::Unsupported(format!("managed network: {e}")),
    }
}

fn finish_network(managed: Option<GatewayJob>, drained: bool) -> Value {
    let mut details = json!({"job_drain_confirmed": drained});
    if let Some(mut job) = managed {
        details["network_proxy"] = job.report.clone();
        match job.finish(drained) {
            Ok(mut audit) => {
                details["network_proxy_audit"] = audit["entries"].take();
                details["network_proxy_audit_errors"] = audit["errors"].take();
            }
            Err(e) => details["network_proxy_error"] = json!(e.to_string()),
        }
    }
    details
}

#[derive(Default)]
pub struct WindowsBackend {
    _gateway: crate::peer::GatewayLease,
}

/// Explicit Windows compatibility profile; never substitutes for native MXC.
pub struct WindowsLegacyBackend;

impl Backend for WindowsLegacyBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: WINDOWS_LEGACY_BACKEND,
            boundary: Boundary::Process,
            cleanup_scope: SCOPE,
        }
    }

    fn supports_output_streaming(&self) -> bool {
        cfg!(feature = "legacy-dev-trial")
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        #[cfg(feature = "legacy-dev-trial")]
        let (ready, probe_error) = match crate::legacy_service::probe_infrastructure() {
            Ok(()) => (true, None),
            Err(error) => (
                false,
                Some(format!(
                    "Legacy infrastructure probe: {:?}, OS status {:?}",
                    error.kind(),
                    error.raw_os_error()
                )),
            ),
        };
        #[cfg(not(feature = "legacy-dev-trial"))]
        let (ready, probe_error): (bool, Option<String>) = (false, None);
        Ok(BackendProbe {
            controls: legacy_controls(ready),
            blockers: if ready {
                Vec::new()
            } else {
                let mut blockers = vec![LEGACY_RUNTIME_BLOCKER.into()];
                blockers.extend(probe_error);
                blockers
            },
            details: legacy_boundary_details(json!({
                "local_status_reachable": ready || crate::legacy_service::probe_status().is_ok(),
                "infrastructure_ready": ready,
                "system_dns_policy": "inherit",
                "system_dns_enforced": false,
                "direct_network_available": ready,
                "direct_network_enforced": false,
            })),
        })
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        Self::prepare_legacy(job, false)
    }

    fn prepare_inspection(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        Self::prepare_legacy(job, true)
    }
}

impl WindowsLegacyBackend {
    fn prepare_legacy(
        job: &JobSpec,
        inspection: bool,
    ) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        let declaration = job.snapshot.declaration();
        if declaration.legacy_network().is_none() && !declaration.legacy_host_network() {
            return Err(ExecutionError::Unsupported(
                "windows.legacy requires an explicit Legacy policy with inherited DNS and enforceable static direct traffic".into(),
            ));
        }
        #[cfg(feature = "legacy-dev-trial")]
        {
            crate::legacy_trial::TrialPrepared::prepare(job.clone(), inspection)
                .map(|prepared| Box::new(prepared) as Box<dyn PreparedTask>)
        }
        #[cfg(not(feature = "legacy-dev-trial"))]
        {
            let _ = inspection;
            Err(ExecutionError::Unsupported(LEGACY_RUNTIME_BLOCKER.into()))
        }
    }
}

// Report the scoped grants separately from host permissions that the
// compatibility profile does not override.
pub(crate) fn legacy_boundary_details(mut details: serde_json::Value) -> serde_json::Value {
    details["filesystem_scope"] = json!("caller_workspace");
    details["global_reads"] = json!("host_acl");
    details["world_writable_writes"] = json!("host_acl");
    details["system_dns"] = json!("inherit");
    details["system_service_egress"] = json!("not_enforced");
    details["offline_boundary"] = json!(false);
    details["direct_network_fence_survives_bfe_restart"] = json!(false);
    details
}

pub(crate) fn legacy_controls(ready: bool) -> BTreeMap<String, ControlSupport> {
    let native = if ready {
        ControlSupport::Native
    } else {
        ControlSupport::Unsupported
    };
    let general = if ready {
        ControlSupport::Partial
    } else {
        ControlSupport::Unsupported
    };
    [
        ("identity".into(), native),
        ("filesystem".into(), general),
        ("network".into(), general),
        (WINDOWS_LEGACY_WORKSPACE_CONTROL.into(), native),
        (WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL.into(), native),
    ]
    .into()
}

#[cfg(test)]
mod legacy_tests {
    use super::*;
    use hypershell_core::backend::BackendRegistry;

    #[test]
    fn conpty_output_cannot_supply_the_launcher_pid() {
        use std::io::Write;
        let (status, mut status_writer) = io::pipe().unwrap();
        status_writer.write_all(&42u32.to_le_bytes()).unwrap();
        drop(status_writer);
        let control = Arc::new(TaskControl::new(None, 4, true));
        let output = capture(
            b"\0\0\0\0".as_slice(),
            4,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(4)),
            Arc::clone(&control),
            OutputStream::Stdout,
            None,
            Some(status),
        )
        .join()
        .unwrap()
        .unwrap();
        assert_eq!(control.started_pid(), Some(42));
        assert_eq!(output, [0; 4]);
    }

    #[test]
    fn legacy_selection_requires_a_qualified_service() {
        let registry = BackendRegistry::new(vec![Arc::new(WindowsLegacyBackend)]).unwrap();
        let report = WindowsLegacyBackend.probe().unwrap();
        let ready = report.details["infrastructure_ready"] == true;
        assert_eq!(report.blockers.is_empty(), ready);
        assert_eq!(report.controls, legacy_controls(ready));
        for requested in ["auto", WINDOWS_LEGACY_BACKEND] {
            let result = registry.select(requested, &[], Boundary::Process, &[]);
            if ready {
                assert!(cfg!(feature = "legacy-dev-trial"));
                assert_eq!(result.unwrap().descriptor().id, WINDOWS_LEGACY_BACKEND);
            } else {
                assert!(matches!(result, Err(reason) if reason.contains(LEGACY_RUNTIME_BLOCKER)));
            }
        }
        assert_eq!(report.details["filesystem_scope"], "caller_workspace");
        assert_eq!(report.details["system_dns_policy"], "inherit");
        assert_eq!(report.details["system_dns_enforced"], false);
        assert_eq!(report.details["direct_network_enforced"], false);
        assert_eq!(report.details["global_reads"], "host_acl");
        assert_eq!(report.details["world_writable_writes"], "host_acl");
        assert_eq!(report.details["system_service_egress"], "not_enforced");
        assert_eq!(report.details["offline_boundary"], false);
        assert_eq!(
            report.details["direct_network_fence_survives_bfe_restart"],
            false
        );
    }
}

fn controls() -> BTreeMap<String, ControlSupport> {
    ["identity", "filesystem", "network", EXPANSION_CONTROL]
        .into_iter()
        .map(|name| (name.into(), ControlSupport::Native))
        .collect()
}

fn text(value: &OsStr) -> Result<String, ExecutionError> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| ExecutionError::Rejected("MXC requires Unicode task inputs".into()))
}

pub(crate) fn local_path(
    field: &str,
    path: &Path,
    allow_root: bool,
) -> Result<String, ExecutionError> {
    windows_path(field, path, allow_root, false)
}

fn windows_path(
    field: &str,
    path: &Path,
    allow_root: bool,
    allow_wildcards: bool,
) -> Result<String, ExecutionError> {
    let rejected =
        || ExecutionError::Unsupported(format!("{field} requires a local Windows drive path"));
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(rejected());
    };
    let drive = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
        _ => return Err(rejected()),
    };
    if parts.next() != Some(Component::RootDir)
        || (!allow_root && parts.as_path().as_os_str().is_empty())
    {
        return Err(rejected());
    }
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    use windows_sys::Win32::{
        Storage::FileSystem::GetDriveTypeW,
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
    };
    // SAFETY: root is a NUL-terminated drive root and remains live for the call.
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_RAMDISK | DRIVE_REMOVABLE
    ) {
        return Err(rejected());
    }
    for atom in parts {
        let Component::Normal(segment) = atom else {
            return Err(rejected());
        };
        let segment = text(segment)?;
        if segment.contains([':', '\0', '<', '>', '|', '"'])
            || segment.ends_with(['.', ' '])
            || (!allow_wildcards && segment.contains(['*', '?']))
        {
            return Err(rejected());
        }
    }
    text(path.as_os_str())
}

fn validate_optional_writable_file(path: &Path) -> Result<(), ExecutionError> {
    use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    let rejected = || {
        ExecutionError::Unsupported(format!(
        "filesystem.read_write_files_if_exists requires a regular, singly linked file with no reparse-point ancestors: {}",
        path.display()
    ))
    };
    for component in path.ancestors() {
        if fs::symlink_metadata(component)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(rejected());
        }
    }
    let file = fs::File::open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if !file.metadata()?.is_file() || info.nNumberOfLinks != 1 {
        return Err(rejected());
    }
    Ok(())
}

// MXC can let a more specific grant override a deny on its parent.
struct GrantFilter<'a> {
    glob_roots: &'a BTreeSet<PathBuf>,
    scratch: &'a Path,
    warning: Option<String>,
    /// Snapshot grants a glob deny covers, left out of the request.
    removed: Vec<PathBuf>,
}

impl GrantFilter<'_> {
    fn covered(&self, path: &Path) -> bool {
        self.glob_roots
            .iter()
            .any(|root| deny_glob::contains(root, path))
    }

    fn paths(
        &mut self,
        entries: &[PathBuf],
        writable: bool,
    ) -> Result<Vec<String>, ExecutionError> {
        let field = if writable {
            "filesystem.read_write"
        } else {
            "filesystem.read_only"
        };
        let mut grants = Vec::new();
        for path in entries {
            let declared = local_path(field, path, false)?;
            // Keep the declared spelling for MXC's precedence rules.
            let physical = (path != self.scratch)
                .then(|| fs::canonicalize(path))
                .transpose()?;
            if let Some(physical) = &physical {
                local_path(field, physical, false)?;
                if self.covered(physical) {
                    self.removed.push(path.clone());
                    continue;
                }
            }
            if self.covered(path) {
                self.removed.push(path.clone());
                continue;
            }
            if writable && self.warning.is_none() {
                let physical = physical.as_deref().unwrap_or(path);
                if let Some(root) = self.glob_roots.iter().find(|root| {
                    root.parent().is_some_and(|parent| {
                        deny_glob::contains(path, parent) || deny_glob::contains(physical, parent)
                    })
                }) {
                    self.warning = Some(format!(
                        "filesystem.deny glob match {root:?} is below read-write grant {declared:?}. Renaming a writable ancestor may invalidate the deny rule"
                    ));
                }
            }
            grants.push(declared);
        }
        Ok(grants)
    }
}

#[cfg(test)]
mod glob_tests {
    use super::*;

    #[test]
    fn strips_both_grant_kinds_but_keeps_ancestors_and_uncreated_scratch() {
        let child = std::env::current_exe().unwrap();
        let denied = child.parent().unwrap().to_owned();
        let parent = denied.parent().unwrap().to_owned();
        let scratch = parent.join("future-scratch");
        let roots = BTreeSet::from([fs::canonicalize(&denied).unwrap()]);
        let mut filter = GrantFilter {
            glob_roots: &roots,
            scratch: &scratch,
            warning: None,
            removed: Vec::new(),
        };
        let entries = [
            parent.clone(),
            denied.clone(),
            child.clone(),
            scratch.clone(),
        ];
        let expected = [parent, scratch.clone()].map(|p| p.into_os_string().into_string().unwrap());
        assert_eq!(filter.paths(&entries, false).unwrap(), expected);
        assert!(filter.warning.is_none());
        assert_eq!(filter.paths(&entries, true).unwrap(), expected);
        assert!(filter.warning.is_some());
        // Each removed snapshot grant is recorded, once per pass.
        assert_eq!(
            filter.removed,
            [denied.clone(), child.clone(), denied, child]
        );
    }
}

struct LaunchInputs {
    request: LaunchRequest,
    payload: Vec<u8>,
    stdin: Option<Vec<u8>>,
    scratch: PathBuf,
    removed_grants: Vec<PathBuf>,
    details: Value,
}

impl WindowsBackend {
    fn validate_job(job: &JobSpec) -> Result<NetworkMode<'_>, ExecutionError> {
        let native = capabilities().map_err(|error| {
            io::Error::other(format!("MXC native capability probe failed: {error}"))
        })?;
        if let Some(reason) = native.blocker {
            return Err(ExecutionError::Unsupported(reason));
        }
        let declaration = job.snapshot.declaration();
        let restrictions = job.snapshot.job_restrictions();
        for (field, declared) in [
            (
                "job.capability_drop",
                !restrictions.capability_drop.is_empty(),
            ),
            (
                "job.additional_deny",
                !restrictions.additional_deny.is_empty(),
            ),
        ] {
            if declared {
                return Err(ExecutionError::Unsupported(format!(
                    "{field} cannot be enforced by windows.mxc"
                )));
            }
        }
        if job.pool.is_some()
            || declaration.execution.process_model != "fresh"
            || declaration.execution.exec_paths.is_some()
            || declaration.execution.allow_child_processes.is_some()
        {
            return Err(ExecutionError::Unsupported(
                "unsupported Windows execution control".into(),
            ));
        }
        if !declaration.identity.clear_environment {
            return Err(ExecutionError::Unsupported(
                "MXC requires identity.clear_environment".into(),
            ));
        }
        let mode = network_plan::select(declaration.network.as_ref())
            .map_err(|message| ExecutionError::Unsupported(message.into()))?;
        let fs = job.snapshot.fs();
        if !native.deny_paths
            && !(fs.deny().is_empty()
                && fs.missing_denies().is_empty()
                && fs.deny_globs().is_empty())
        {
            return Err(ExecutionError::Unsupported(
                "filesystem.deny requires native MXC deny-path support".into(),
            ));
        }
        Ok(mode)
    }

    // Construct and encode the exact inputs without starting a gateway,
    // creating scratch, probing a launch or allocating a Windows Job.
    fn launch_inputs(
        job: &JobSpec,
        network: LaunchNetwork,
        managed_network: Option<&GatewayJob>,
    ) -> Result<LaunchInputs, ExecutionError> {
        let declaration = job.snapshot.declaration();
        let restrictions = job.snapshot.job_restrictions();
        let task = job
            .snapshot
            .task_policy()
            .ok_or(ExecutionError::WrongBackend)?;
        let mut env = BTreeMap::new();
        for (key, value) in task
            .inherited_environment
            .iter()
            .chain(&task.environment)
            .chain(&job.env)
            .chain(managed_network.into_iter().flat_map(GatewayJob::env))
        {
            env.insert(text(key)?.to_ascii_uppercase(), text(value)?);
        }
        let fs = job.snapshot.fs();
        let mut deny = fs
            .deny()
            .iter()
            .flat_map(|rule| [&rule.declared, &rule.resolved])
            .chain(fs.missing_denies())
            .map(|path| local_path("filesystem.deny", path, false))
            .collect::<Result<Vec<_>, _>>()?;
        let mut glob_roots = BTreeSet::new();
        let mut glob_report = Vec::new();
        let mut budget = deny_glob::Budget::default();
        for pattern in fs.deny_globs() {
            let name = windows_path("filesystem.deny glob", pattern, false, true)?;
            let matches = deny_glob::expand(pattern, &mut budget).map_err(|error| {
                let message = format!("filesystem.deny glob {name:?}: {error}");
                if error.kind() == io::ErrorKind::InvalidInput {
                    ExecutionError::Rejected(message)
                } else {
                    io::Error::new(error.kind(), message).into()
                }
            })?;
            glob_report.push(json!({"pattern": name, "matches": matches.len()}));
            for path in matches {
                glob_roots.insert(fs::canonicalize(&path).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("filesystem.deny match {}: {error}", path.display()),
                    )
                })?);
                glob_roots.insert(path);
            }
        }
        if !glob_roots.is_empty() {
            for path in &glob_roots {
                deny.push(local_path("filesystem.deny glob match", path, false)?);
            }
            deny.sort_unstable();
            deny.dedup();
        }
        for path in fs.optional_writable_files() {
            validate_optional_writable_file(path)?;
        }
        let mut grants = GrantFilter {
            glob_roots: &glob_roots,
            scratch: job.snapshot.job_scratch_root(),
            warning: None,
            removed: Vec::new(),
        };
        if job.interactive_stdio && (job.stdin.is_some() || job.python.is_some()) {
            return Err(ExecutionError::Rejected(
                "MXC terminal requires argv and live input".into(),
            ));
        }
        let mut request = LaunchRequest {
            terminal: job.interactive_stdio,
            ingress: declaration
                .network
                .as_ref()
                .is_none_or(|n| n.allows_ingress()),
            network,
            argv: job
                .argv
                .iter()
                .map(|arg| text(arg))
                .collect::<Result<_, _>>()?,
            cwd: local_path("cwd", job.cwd.as_deref().unwrap_or(&task.cwd), true)?,
            environment: env.into_iter().collect(),
            read_only: grants.paths(fs.readonly(), false)?,
            read_write: grants.paths(fs.writable(), true)?,
            deny,
        };
        // Count explicit grants before Python can add its runtime installation.
        let removed_read_only = fs.readonly().len() - request.read_only.len();
        let removed_read_write = fs.writable().len() - request.read_write.len();
        let stdin = match &job.python {
            Some(python) => {
                let (argv, runtime_root, input) = crate::python::prepare(
                    python,
                    job.snapshot.workspace_root(),
                    job.stdin.as_deref(),
                )?;
                if restrictions
                    .filesystem
                    .as_ref()
                    .and_then(|fs| fs.read_only.as_ref())
                    .is_some()
                    && !fs.readonly().iter().any(|path| {
                        fs::canonicalize(path)
                            .is_ok_and(|allowed| Path::new(&runtime_root).starts_with(allowed))
                    })
                {
                    return Err(ExecutionError::Rejected(
                        "job.filesystem.read_only excludes the Python runtime installation".into(),
                    ));
                }
                request.argv = argv;
                if !grants.covered(Path::new(&runtime_root)) {
                    request.read_only.push(runtime_root);
                }
                request.read_only.sort_unstable();
                request.read_only.dedup();
                Some(input)
            }
            None => job.stdin.clone(),
        };
        let scratch = job.snapshot.job_scratch_root().to_owned();
        if !scratch.as_os_str().is_empty() {
            local_path("scratch", &scratch, false)?;
        }
        if let Some(ca_path) = managed_network.and_then(GatewayJob::ca_path) {
            if scratch.as_os_str().is_empty() {
                return Err(ExecutionError::Unsupported(
                    "proxy CA requires job scratch".into(),
                ));
            }
            let directory = ca_path
                .parent()
                .ok_or_else(|| ExecutionError::Rejected("missing proxy CA directory".into()))?;
            if !request
                .read_write
                .iter()
                .chain(&request.read_only)
                .any(|root| directory.starts_with(root))
            {
                request
                    .read_only
                    .push(local_path("gateway", directory, false)?);
            }
        }
        let payload = launcher::encode_request(&request)
            .map_err(|error| ExecutionError::Rejected(error.to_string()))?;
        let mut details = json!({});
        if !glob_report.is_empty() {
            details["filesystem_deny_globs"] = json!(glob_report);
            details["filesystem_deny_glob_removed_grants"] = json!({
                "read_only": removed_read_only,
                "read_write": removed_read_write,
            });
        }
        if let Some(warning) = grants.warning {
            details["filesystem_deny_glob_warnings"] = json!([warning]);
        }
        Ok(LaunchInputs {
            request,
            payload,
            stdin,
            scratch,
            removed_grants: grants.removed,
            details,
        })
    }
}

impl Backend for WindowsBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: ID,
            boundary: Boundary::Process,
            cleanup_scope: SCOPE,
        }
    }

    fn supports_output_streaming(&self) -> bool {
        true
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        let native = capabilities()?;
        let mut details = json!({
            "psec_api_present": native.psec,
            "deny_paths": native.deny_paths,
            "network_modes":["offline","host","proxy"],
            "proxy_backends":["rust"],
            "proxy_attribution":"dedicated_listener",
            "policy_installation": "at_launch",
        });
        if !native.psec {
            details["legacy_fallback"] = json!({
                "available": false,
                "reason": LEGACY_BLOCKER,
            });
        }
        Ok(BackendProbe {
            controls: controls(),
            blockers: native.blocker.into_iter().collect(),
            details,
        })
    }

    fn preflight_credentials(&self, job: &JobSpec) -> Result<(), ExecutionError> {
        crate::job::resolve_limits(job.resources)?;
        if job.python.is_some() || !matches!(Self::validate_job(job)?, NetworkMode::Offline) {
            return Err(ExecutionError::Unsupported(
                "credentials require an offline MXC command".into(),
            ));
        }
        // No grant yet. Preparation repeats path and size checks with the
        // final environment and the then-current filesystem view.
        Self::launch_inputs(job, LaunchNetwork::Offline, None).map(|_| ())
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        let resources = crate::job::resolve_limits(job.resources)?;
        let mode = Self::validate_job(job)?;
        let declaration = job.snapshot.declaration();
        let (network, managed_network) = match mode {
            NetworkMode::Offline => (LaunchNetwork::Offline, None),
            NetworkMode::Host => (LaunchNetwork::Host, None),
            NetworkMode::Proxy(policy) => {
                let id = format!(
                    "hypershell-mxc-{}-{}",
                    job.snapshot.generation(),
                    NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed)
                );
                let proxy = GatewayJob::start(
                    policy,
                    job.snapshot.job_scratch_root(),
                    id,
                    declaration.audit.record_allowed,
                )
                .map_err(network_error)?;
                (
                    LaunchNetwork::Proxy {
                        url: proxy.url.clone(),
                        peer: proxy.name.clone(),
                    },
                    Some(proxy),
                )
            }
        };
        let LaunchInputs {
            request,
            payload,
            stdin,
            scratch,
            removed_grants,
            mut details,
        } = Self::launch_inputs(job, network, managed_network.as_ref())?;
        probe_request(&request)?;
        let job_object = Job::with_limits(resources, 1)?;
        details["request_capability_probe"] = json!("passed");
        details["job_object"] = json!("created");
        details["policy_installation"] = json!("at_launch");
        details["resource_budget"] = json!({
            "resources": resources,
            "wall_time_ms": declaration.resources.wall_time_ms(),
        });
        let mut report = PreparationReport {
            backend: ID,
            cleanup_scope: SCOPE,
            controls: controls(),
            details,
        };
        let mode = match &request.network {
            LaunchNetwork::Offline => "offline",
            LaunchNetwork::Host => "host",
            LaunchNetwork::Proxy { .. } => "proxy",
        };
        let mut effective = json!({
            "backend": ID,
            "resources": resources,
            "wall_time_ms": declaration.resources.wall_time_ms(),
            "network": mode,
            "network_ingress": if request.ingress {"allow"} else {"deny"},
            "ingress_enforcement": "native",
            "mxc_ingress": if crate::network_plan::plan(&request.network, request.ingress).ingress {"allow"} else {"deny"},
            "filesystem": {
                "read_only": request.read_only,
                "read_write": request.read_write,
                "deny": request.deny,
            }
        });
        if !scratch.as_os_str().is_empty() {
            fs::create_dir(&scratch)?;
        }
        if let Some(managed) = &managed_network {
            if let Err(e) = managed.materialize_ca() {
                let _ = remove_scratch(&scratch);
                return Err(network_error(e));
            }
            report.details["network_proxy"] = managed.report.clone();
            effective["network_proxy_revision"] = json!(2);
            effective["network_proxy_backend"] = json!("rust");
            effective["network_proxy_tls"] = managed.report["tls"].clone();
            effective["proxy_ingress_shape"] = json!("identity-scoped");
        }
        Ok(Box::new(Prepared {
            payload,
            interactive: job.interactive_stdio,
            job: job_object,
            managed_network,
            stdin,
            stdout_max: declaration.resources.stdout_max,
            stderr_max: declaration.resources.stderr_max,
            scratch,
            report,
            effective,
            removed_grants,
        }))
    }
}

#[derive(Debug)]
struct Prepared {
    managed_network: Option<GatewayJob>,
    payload: Vec<u8>,
    interactive: bool,
    job: Job,
    stdin: Option<Vec<u8>>,
    stdout_max: u64,
    stderr_max: u64,
    scratch: PathBuf,
    report: PreparationReport,
    effective: Value,
    removed_grants: Vec<PathBuf>,
}

fn remove_scratch(path: &std::path::Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        Ok(())
    } else {
        fs::remove_dir_all(path)
    }
}

fn capture(
    mut pipe: impl Read + Send + 'static,
    limit: usize,
    exceeded: Arc<AtomicBool>,
    budget: Arc<AtomicUsize>,
    control: Arc<TaskControl>,
    stream: OutputStream,
    terminal: Option<Arc<Terminal>>,
    mut status: Option<io::PipeReader>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        // Launch status travels outside the ConPTY stream. The pipe launcher
        // shares its stdout with status, before any workload data.
        if matches!(stream, OutputStream::Stdout) {
            let launch: &mut dyn Read = match &mut status {
                Some(status) => status,
                None => &mut pipe,
            };
            let mut pid = [0; 4];
            if let Err(error) = launch.read_exact(&mut pid) {
                return if error.kind() == io::ErrorKind::UnexpectedEof {
                    Ok(Vec::new())
                } else {
                    Err(error)
                };
            }
            let pid = u32::from_le_bytes(pid);
            if pid == launcher::LAUNCH_ERROR_PID {
                let mut message = Vec::new();
                launch.take(launcher::LAUNCH_ERROR_MAX as u64)
                    .read_to_end(&mut message)?;
                return Err(io::Error::other(
                    String::from_utf8_lossy(&message).into_owned(),
                ));
            }
            control.mark_started(pid);
        }
        let mut captured = CapturedStream::default();
        let mut delivered = 0usize;
        let mut buffer = [0; 8192];
        loop {
            let n = pipe.read(&mut buffer)?;
            if n == 0 {
                return Ok(captured.take_local());
            }
            let requested = n.min(limit.saturating_sub(delivered));
            let mut remaining = budget.load(Ordering::Acquire);
            loop {
                match budget.compare_exchange_weak(
                    remaining,
                    remaining.saturating_sub(requested),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(current) => remaining = current,
                }
            }
            let keep = remaining.min(requested);
            if keep < n {
                exceeded.store(true, Ordering::Release);
            }
            if keep > 0 {
                if let Some(terminal) = &terminal {
                    terminal.publish(&buffer[..keep])?;
                }
                if terminal.is_none() || control.output_limit() != 0 {
                    captured.append(Some(&control), stream, &buffer[..keep]);
                }
                delivered += keep;
            }
        }
    })
}

type PipeReader = thread::JoinHandle<io::Result<Vec<u8>>>;

// Dropping the job may close the last pipe writers even when termination could
// not be confirmed. Give both readers a shared grace period to collect the tail.
// If a writer survives, cancel pending synchronous reads without blocking forever.
fn drain_after_failure(readers: [Option<&PipeReader>; 2], grace: Duration) -> [bool; 2] {
    let start = Instant::now();
    let mut incomplete = [false; 2];
    loop {
        let pending = readers.map(|reader| reader.is_some_and(|reader| !reader.is_finished()));
        if !pending.contains(&true) {
            break;
        }
        let elapsed = start.elapsed();
        if elapsed >= grace {
            for (i, reader) in readers.iter().enumerate() {
                if let Some(reader) = reader.filter(|_| pending[i]) {
                    incomplete[i] = true;
                    // SAFETY: this is a live handle to our dedicated capture thread.
                    // Retry if cancellation raced with the next read.
                    unsafe {
                        windows_sys::Win32::System::IO::CancelSynchronousIo(reader.as_raw_handle());
                    }
                }
            }
            if elapsed >= grace + Duration::from_millis(100) {
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    incomplete
}

impl PreparedTask for Prepared {
    fn report(&self) -> &PreparationReport {
        &self.report
    }
    fn effective_policy(&self) -> &Value {
        &self.effective
    }
    fn removed_grants(&self) -> &[PathBuf] {
        &self.removed_grants
    }
    fn discard(self: Box<Self>) -> Result<(), ExecutionError> {
        finish_network(self.managed_network, true);
        Ok(remove_scratch(&self.scratch)?)
    }

    fn execute(
        mut self: Box<Self>,
        control: Arc<TaskControl>,
    ) -> Result<TaskOutcome, ExecutionError> {
        if let Some(proxy) = &mut self.managed_network {
            proxy.mark_launch_attempt();
        }
        let started = Instant::now();
        let job = self.job;
        let launcher::Started { process, stdout, stderr, status, terminal } =
            match launcher::start(&job, self.payload, &self.stdin, self.interactive) {
                Ok(started) => started,
                Err(error) => {
                    let drained = job.terminate_and_confirm(Duration::from_secs(5)).is_ok();
                    let details = finish_network(self.managed_network, drained);
                    let cleanup_completed = drained && remove_scratch(&self.scratch).is_ok();
                    return Ok(TaskOutcome {
                        pid: None,
                        reason: TerminationReason::RuntimeError {
                            message: error.to_string(),
                        },
                        exit_code: 125,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        elapsed: started.elapsed(),
                        queue_duration: Duration::ZERO,
                        cleanup_completed,
                        details,
                    });
                }
            };
        let (mirror, console) = match terminal {
            Some((mirror, console)) => {
                control.attach_terminal(mirror.clone());
                (Some(mirror), Some(console))
            }
            None => (None, None),
        };
        let exceeded = Arc::new(AtomicBool::new(false));
        let budget = Arc::new(AtomicUsize::new(match control.output_limit() {
            0 => usize::MAX,
            limit => limit,
        }));
        let per_stream = |limit| match limit {
            0 => usize::MAX,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        };
        let stdout = capture(
            stdout,
            per_stream(self.stdout_max),
            Arc::clone(&exceeded),
            Arc::clone(&budget),
            Arc::clone(&control),
            OutputStream::Stdout,
            mirror,
            status,
        );
        let stderr = stderr.map(|stderr| {
            capture(
                stderr,
                per_stream(self.stderr_max),
                Arc::clone(&exceeded),
                budget,
                Arc::clone(&control),
                OutputStream::Stderr,
                None,
                None,
            )
        });
        let mut reason = loop {
            if let Some(stop) = control.stop_reason() {
                break match stop {
                    TaskStop::Killed => TerminationReason::Killed,
                    TaskStop::Revoked => TerminationReason::Revoked,
                };
            }
            if control.take_signals().any(|signal| {
                !matches!(signal, hypershell_core::backend::TaskSignal::WindowChanged)
            }) {
                break TerminationReason::Killed;
            }
            if control
                .timeout()
                .is_some_and(|timeout| started.elapsed() >= timeout)
            {
                break TerminationReason::Timeout;
            }
            if exceeded.load(Ordering::Acquire) {
                break TerminationReason::OutputLimit;
            }
            match launcher::try_exit(&process) {
                Ok(Some(code)) => break TerminationReason::Exited { code },
                Ok(None) => {}
                Err(_) => {
                    break TerminationReason::RuntimeError {
                        message: "MXC exit observation failed".into(),
                    };
                }
            }
            if console.as_ref().is_some_and(|console| {
                console.input_stopped() || (control.started_pid().is_some() && stdout.is_finished())
            }) {
                break TerminationReason::RuntimeError {
                    message: "MXC terminal relay stopped before workload exit".into(),
                };
            }
            thread::sleep(Duration::from_millis(10));
        };
        let drained = job.terminate_and_confirm(Duration::from_secs(5));
        let mut details = finish_network(self.managed_network, drained.is_ok());
        drop(job);
        // Reap the workload before closing ConPTY, and let the reader drain
        // while ClosePseudoConsole runs on older Windows.
        let console_closed = console.map_or(Ok(()), |console| console.close(&stdout));
        let [out_incomplete, err_incomplete] = if drained.is_err() || console_closed.is_err() {
            drain_after_failure([Some(&stdout), stderr.as_ref()], Duration::from_millis(200))
        } else {
            [false; 2]
        };
        let collect = |reader: PipeReader, incomplete: bool| {
            if incomplete {
                // The core seals the published prefix. Cancellation can fail if
                // the reader is not in a system call, so never join a stuck reader.
                if !reader.is_finished() {
                    return Ok(Vec::new());
                }
                // A read may have reached EOF just as cancellation was issued.
                return Ok(reader.join().ok().and_then(Result::ok).unwrap_or_default());
            }
            reader
                .join()
                .map_err(|_| io::Error::other("MXC pipe reader panicked"))?
        };
        let stdout = collect(stdout, out_incomplete);
        let stderr = stderr
            .map(|stderr| collect(stderr, err_incomplete))
            .transpose();
        let pid = control.started_pid();
        let (stdout, launch_error) = match stdout {
            Ok(output) => (output, None),
            Err(error) if pid.is_none() => (Vec::new(), Some(error.to_string())),
            Err(error) => return Err(error.into()),
        };
        let stderr = stderr?.unwrap_or_default();
        if matches!(reason, TerminationReason::Exited { .. }) {
            if pid.is_none() {
                reason = TerminationReason::RuntimeError {
                    message: launch_error
                        .filter(|message| !message.is_empty())
                        .unwrap_or_else(|| "MXC launcher stopped before workload start".into()),
                };
            } else if exceeded.load(Ordering::Acquire) {
                reason = TerminationReason::OutputLimit;
            } else if let Err(error) = &console_closed {
                reason = TerminationReason::RuntimeError { message: error.to_string() };
            } else if let Some(error) = details["network_proxy_error"].as_str() {
                reason = TerminationReason::RuntimeError {
                    message: format!("gateway finish failed: {error}"),
                };
            }
        }
        if out_incomplete || err_incomplete {
            details["output_drain_confirmed"] = json!(false);
        }
        let cleanup_completed = drained.is_ok()
            && console_closed.is_ok()
            && remove_scratch(&self.scratch).is_ok();
        let exit_code = reason.lifecycle_exit_code();
        Ok(TaskOutcome {
            pid,
            reason,
            exit_code,
            stdout,
            stderr,
            elapsed: started.elapsed(),
            queue_duration: Duration::ZERO,
            cleanup_completed,
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn termination_ca_is_materialized_in_job_scratch_and_removed() {
        use hypershell_gateway::managed_proxy::{
            materialize_ca_file, proxy_environment, ManagedProxyJob,
        };
        let profile = include_str!("../../../profiles/windows/network-proxy.toml")
            .replace("passthrough", "authorized_termination")
            .replace("l4", "l7");
        let policy = hypershell_core::policy::v1::PolicyDocumentV1::parse(&profile)
            .unwrap()
            .network
            .unwrap();
        let job = ManagedProxyJob::prepare_dedicated(&policy, "scratch-ca", false).unwrap();
        let scratch =
            std::env::temp_dir().join(format!("hypershell-ca-test-{}", std::process::id()));
        fs::create_dir(&scratch).unwrap();
        let path = crate::peer::scratch_ca_path(&scratch);
        let pem = job.ca_bundle().unwrap();
        materialize_ca_file(&path, pem).unwrap();
        let endpoint = serde_json::from_value(job.report()["sandbox_endpoint"].clone()).unwrap();
        let env = proxy_environment(Some(&path), endpoint);
        assert!(env
            .iter()
            .any(|(key, value)| key == "SSL_CERT_FILE" && value == path.as_os_str()));
        assert_eq!(fs::read(&path).unwrap(), pem);
        remove_scratch(&scratch).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn failed_cleanup_accepts_finished_readers_and_bounds_stalled_ones() {
        let complete = thread::spawn(|| Ok(b"tail".to_vec()));
        let (release, wait) = std::sync::mpsc::channel();
        let stalled = thread::spawn(move || {
            let _ = wait.recv();
            Ok(Vec::new())
        });
        let start = Instant::now();
        let incomplete = drain_after_failure([Some(&complete), Some(&stalled)], Duration::from_millis(200));
        let elapsed = start.elapsed();
        release.send(()).unwrap();
        stalled.join().unwrap().unwrap();
        assert_eq!(incomplete, [false, true]);
        assert_eq!(complete.join().unwrap().unwrap(), b"tail");
        assert!(elapsed >= Duration::from_millis(200));
        assert!(elapsed < Duration::from_secs(3));
    }

    #[test]
    fn failed_cleanup_cancels_a_pipe_read_while_the_writer_is_open() {
        use std::os::windows::io::FromRawHandle;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::System::Pipes::CreatePipe;

        let (mut read, mut write) = (null_mut(), null_mut());
        // SAFETY: CreatePipe initializes two owned handles on success.
        let (mut pipe, writer) = unsafe {
            assert_ne!(CreatePipe(&mut read, &mut write, null(), 0), 0);
            (
                fs::File::from_raw_handle(read),
                fs::File::from_raw_handle(write),
            )
        };
        let (started, ready) = std::sync::mpsc::channel();
        let blocked = thread::spawn(move || {
            started.send(()).unwrap();
            pipe.read_exact(&mut [0u8]).map(|_| Vec::new())
        });
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        let other = thread::spawn(|| Ok(Vec::new()));
        let incomplete = drain_after_failure([Some(&blocked), Some(&other)], Duration::from_millis(50));
        let stopped = blocked.is_finished();
        drop(writer);
        other.join().unwrap().unwrap();
        assert!(incomplete[0]);
        assert!(stopped);
        assert!(blocked.join().unwrap().is_err());
    }

    #[test]
    fn capture_excludes_helper_metadata_and_limits_both_streams() {
        let control = Arc::new(TaskControl::new(None, 5, false));
        let budget = Arc::new(AtomicUsize::new(control.output_limit()));
        let exceeded = Arc::new(AtomicBool::new(false));
        let read = |stream, data: &'static [u8], limit| {
            capture(
                data,
                limit,
                Arc::clone(&exceeded),
                Arc::clone(&budget),
                Arc::clone(&control),
                stream,
                None,
                None,
            )
            .join()
            .unwrap()
        };
        let error = read(OutputStream::Stdout, b"\0\0\0\0failed", 2).unwrap_err();
        assert_eq!(error.to_string(), "failed");
        assert_eq!(control.started_pid(), None);
        assert_eq!(budget.load(Ordering::Acquire), 5);

        let out = read(OutputStream::Stdout, b"*\0\0\0abc", 2).unwrap();
        assert_eq!(control.started_pid(), Some(42));
        assert_eq!(out, b"ab");
        assert!(exceeded.swap(false, Ordering::AcqRel));
        let err = read(OutputStream::Stderr, b"\0\xffcd", 4).unwrap();
        assert_eq!(err, b"\0\xffc");
        assert!(exceeded.load(Ordering::Acquire));
        assert_eq!(budget.load(Ordering::Acquire), 0);
    }
}
