//! Per-job filesystem additions over IPC: the Runtime applies them as sent
//! and only hands them to a backend that reports the expansion control.

mod common;

use hypershell_core::{
    backend::{
        Backend, BackendDescriptor, BackendProbe, BackendRegistry, Boundary, ControlSupport,
        PreparationReport, PreparedTask, TaskControl, TaskOutcome, EXPANSION_CONTROL,
    },
    control::Controller,
    execution::{CleanupScope, ExecutionError, JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler},
    protocol::{Request, Response},
};
use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

/// Writable grants of every prepared job, in order.
type Seen = Arc<Mutex<Vec<Vec<PathBuf>>>>;
/// Grants the fake backend drops while preparing, like an MXC glob deny.
type Removed = Arc<Mutex<Vec<PathBuf>>>;

#[derive(Debug)]
struct Plan {
    report: PreparationReport,
    effective: Value,
    removed: Vec<PathBuf>,
}

impl PreparedTask for Plan {
    fn report(&self) -> &PreparationReport {
        &self.report
    }

    fn effective_policy(&self) -> &Value {
        &self.effective
    }

    fn removed_grants(&self) -> &[PathBuf] {
        &self.removed
    }

    fn execute(self: Box<Self>, control: Arc<TaskControl>) -> Result<TaskOutcome, ExecutionError> {
        control.mark_started(42);
        Ok(TaskOutcome {
            pid: Some(42),
            reason: TerminationReason::Exited { code: 0 },
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            elapsed: Duration::ZERO,
            queue_duration: Duration::ZERO,
            cleanup_completed: true,
            details: Value::Null,
        })
    }

    fn discard(self: Box<Self>) -> Result<(), ExecutionError> {
        Ok(())
    }
}

struct Fake {
    expansion: bool,
    seen: Seen,
    removed: Removed,
}

impl Backend for Fake {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            #[cfg(windows)]
            id: "windows.mxc",
            #[cfg(not(windows))]
            id: "linux.process",
            boundary: Boundary::Process,
            cleanup_scope: CleanupScope::ProcessTree,
        }
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        #[cfg(windows)]
        let required = ["identity", "filesystem", "network"];
        #[cfg(not(windows))]
        let required = [
            "identity",
            "filesystem",
            "isolation",
            "capabilities.linux",
            "syscalls",
        ];
        let mut controls: Vec<_> = required
            .into_iter()
            .map(|name| (name.to_owned(), ControlSupport::Native))
            .collect();
        if self.expansion {
            controls.push((EXPANSION_CONTROL.to_owned(), ControlSupport::Native));
        }
        Ok(BackendProbe {
            controls: controls.into_iter().collect(),
            blockers: Vec::new(),
            details: Value::Null,
        })
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        self.seen
            .lock()
            .unwrap()
            .push(job.snapshot.fs().writable().to_vec());
        Ok(Box::new(Plan {
            report: PreparationReport {
                backend: self.descriptor().id,
                cleanup_scope: CleanupScope::ProcessTree,
                controls: self.probe()?.controls,
                details: Value::Null,
            },
            effective: json!({"fake": true}),
            removed: self.removed.lock().unwrap().clone(),
        }))
    }
}

struct Fixture {
    root: PathBuf,
    controller: Controller,
    seen: Seen,
    removed: Removed,
    next_id: AtomicU32,
}

impl Fixture {
    fn new(expansion_control: bool) -> Self {
        let root = common::fixture_root("additions");
        for dir in ["work", "extra/data/.git", "outside"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let seen = Seen::default();
        let removed = Removed::default();
        let backends = BackendRegistry::new(vec![Arc::new(Fake {
            expansion: expansion_control,
            seen: Arc::clone(&seen),
            removed: Arc::clone(&removed),
        })])
        .unwrap();
        let context = CompileContext {
            workspace: root.join("work"),
            job_scratch: root.clone(),
            agent_root: PathBuf::new(),
            uid: 0,
        };
        let controller = Controller::new(
            Runtime::new(backends).unwrap(),
            PolicyCompiler::new(None),
            context,
        )
        .unwrap();
        Self {
            root,
            controller,
            seen,
            removed,
            next_id: AtomicU32::new(1),
        }
    }

    fn path(&self, relative: &str) -> String {
        self.root.join(relative).display().to_string()
    }

    fn send(&self, mut message: Value) -> Response {
        message["id"] = self.next_id.fetch_add(1, Ordering::Relaxed).into();
        self.controller
            .handle(serde_json::from_value::<Request>(message).unwrap())
    }

    fn register(&self, read_only: &[String]) -> (String, u64) {
        let mut profile = common::filesystem_profile();
        // The fake backend only needs the fixture workspace.
        profile["identity"]["environment"] = toml::Value::Table(toml::Table::new());
        profile["filesystem"]["read_write"] = toml::Value::try_from(["${WORKSPACE}"]).unwrap();
        profile["filesystem"]["read_only"] = toml::Value::try_from(read_only).unwrap();
        let source = toml::to_string(&profile).unwrap();
        let response = self.send(json!({"type": "policy.register", "source": source}));
        assert_eq!(response.kind, "policy_ok", "{:?}", response.data);
        (
            response.data["instance_id"].as_str().unwrap().to_owned(),
            response.data["generation"].as_u64().unwrap(),
        )
    }

    fn run(&self, policy: &(String, u64), filesystem: Value) -> Response {
        self.send(json!({
            "type": "job.run",
            "instance_id": policy.0,
            "generation": policy.1,
            "argv": ["/bin/true"],
            "restrictions": {"filesystem": filesystem},
        }))
    }

    fn prepared(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn an_added_grant_launches_without_a_round_trip_and_is_reported() {
    let fixture = Fixture::new(true);
    let policy = fixture.register(&[fixture.path("extra/data/.git")]);
    let data = fixture.path("extra/data");
    let started = fixture.run(&policy, json!({"add_read_write": [data]}));
    assert_eq!(started.kind, "job.started", "{:?}", started.data);
    let expected = json!([{"mode": "read_write", "path": data}]);
    assert_eq!(started.data["expansion"], expected);
    assert!(fixture.seen.lock().unwrap()[0].contains(&PathBuf::from(&data)));

    let job_id = started.data["job_id"].clone();
    let info = fixture.send(json!({"type": "job.inspect", "job_id": job_id}));
    assert_eq!(info.data["expansion"], expected);
    let done = loop {
        let done = fixture.send(json!({"type": "job.wait", "job_id": job_id}));
        if done.kind == "job.done" {
            break done;
        }
        assert_eq!(done.kind, "job.pending", "{:?}", done.data);
    };
    assert_eq!(done.data["expansion"], expected);
}

#[test]
fn additions_a_glob_deny_removes_during_preparation_are_not_reported() {
    let fixture = Fixture::new(true);
    let policy = fixture.register(&[fixture.path("extra/data/.git")]);
    let data = fixture.path("extra/data");
    let outside = fixture.path("outside");
    // The backend drops `outside`, as MXC does for a grant a glob deny covers.
    *fixture.removed.lock().unwrap() = vec![PathBuf::from(&outside)];
    let started = fixture.run(&policy, json!({"add_read_write": [data, outside]}));
    assert_eq!(started.kind, "job.started", "{:?}", started.data);
    let expected = json!([{"mode": "read_write", "path": data}]);
    assert_eq!(started.data["expansion"], expected);
    let job_id = started.data["job_id"].clone();
    let info = fixture.send(json!({"type": "job.inspect", "job_id": job_id}));
    assert_eq!(info.data["expansion"], expected);
    let done = loop {
        let done = fixture.send(json!({"type": "job.wait", "job_id": job_id}));
        if done.kind == "job.done" {
            break done;
        }
    };
    assert_eq!(done.data["expansion"], expected);

    // When the backend drops every addition, nothing was added.
    *fixture.removed.lock().unwrap() = vec![PathBuf::from(&data), PathBuf::from(&outside)];
    let started = fixture.run(&policy, json!({"add_read_write": [data, outside]}));
    assert_eq!(started.kind, "job.started", "{:?}", started.data);
    assert!(started.data["expansion"].is_null());
}

#[test]
fn a_backend_without_the_expansion_control_never_receives_additions() {
    let fixture = Fixture::new(false);
    let policy = fixture.register(&[fixture.path("extra/data/.git")]);
    let response = fixture.run(
        &policy,
        json!({"add_read_write": [fixture.path("extra/data")]}),
    );
    assert_eq!(response.kind, "error", "{:?}", response.data);
    assert_eq!(response.data["code"], "policy_unsupported");
    assert!(response.data["message"]
        .as_str()
        .unwrap()
        .contains("filesystem.expansion"));
    assert_eq!(fixture.prepared(), 0);
    // A job without additions still runs on that backend.
    let started = fixture.run(&policy, json!({"read_write": [fixture.path("work")]}));
    assert_eq!(started.kind, "job.started", "{:?}", started.data);
    assert!(started.data["expansion"].is_null());
}

#[test]
fn removed_approval_messages_are_unknown() {
    let mut request = json!({
        "id": 1,
        "type": "job.run",
        "instance_id": "test",
        "generation": 1,
        "argv": ["/bin/true"],
    });
    serde_json::from_value::<Request>(request.clone()).unwrap();
    request["expansion"] = json!({"read_write": ["/extra/data"]});
    assert!(serde_json::from_value::<Request>(request).is_err());
    let approve = json!({"id": 2, "type": "job.approve", "approval_id": "x"});
    assert!(serde_json::from_value::<Request>(approve).is_err());
}

#[test]
fn invalid_resources_never_reach_prepare() {
    let fixture = Fixture::new(true);
    let (instance, generation) = fixture.register(&[]);
    for (name, value) in [
        ("max_memory_bytes", 0),
        ("max_cpu_percent", 0),
        ("max_cpu_percent", 101),
        ("max_processes", 0),
    ] {
        let mut request = json!({"type":"job.run","instance_id":instance,"generation":generation,"argv":["/bin/true"]});
        request[name] = json!(value);
        let response = fixture.send(request);
        assert_eq!(response.kind, "error", "{:?}", response.data);
        assert!(
            response.data["message"].as_str().unwrap().contains(name),
            "{:?}",
            response.data
        );
        assert_eq!(fixture.prepared(), 0);
    }
    for (i, percent) in [None, Some(1), Some(100)].into_iter().enumerate() {
        let mut request = json!({"type":"job.run","instance_id":instance,"generation":generation,"argv":["/bin/true"]});
        if let Some(value) = percent {
            request["max_cpu_percent"] = json!(value);
        }
        let response = fixture.send(request);
        assert_eq!(response.kind, "job.started", "{:?}", response.data);
        assert_eq!(fixture.prepared(), i + 1);
    }
}
