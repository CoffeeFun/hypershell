mod common;

use hypershell_core::policy::{
    v1::DevicesDefault, CompileContext, JobFilesystemRestrictions, JobRestrictions, PolicyCompiler,
    PolicyDeclaration, PolicyError,
};
use hypershell_core::{
    backend::{
        Backend, BackendDescriptor, BackendProbe, BackendRegistry, Boundary, ControlSupport,
        PreparationReport, PreparedTask, TaskControl, TaskOutcome,
    },
    execution::{
        CleanupScope, ExecutionBackend, ExecutionError, JobSpec, PythonJob, Runtime,
        TerminationReason,
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = common::fixture_root("policy-v1");
        fs::create_dir(path.join("work")).unwrap();
        fs::create_dir(path.join("work/limited")).unwrap();
        fs::create_dir(path.join("outside")).unwrap();
        Self(path)
    }

    fn context(&self) -> CompileContext {
        CompileContext {
            workspace: self.0.join("work"),
            job_scratch: self.0.clone(),
            agent_root: PathBuf::new(),
            uid: 0,
        }
    }

    fn filesystem_declaration(
        read_only: &[&Path],
        optional: &[&str],
        deny: &[&Path],
    ) -> PolicyDeclaration {
        let mut profile = common::filesystem_profile();
        let fs = &mut profile["filesystem"];
        fs["read_only"] = toml::Value::try_from(read_only).unwrap();
        fs["read_only_if_exists"] = toml::Value::try_from(optional).unwrap();
        fs["deny"] = toml::Value::try_from(deny).unwrap();
        PolicyDeclaration::parse(&toml::to_string(&profile).unwrap()).unwrap()
    }

    // Keep the Linux profile for tests of Linux-specific declarations and controls.
    fn source() -> String {
        let bundled = include_str!("../../../profiles/python-code.toml");
        let start = bundled.find("read_only = ").unwrap();
        let end = start + bundled[start..].find('\n').unwrap();
        let mut source = bundled.to_owned();
        source.replace_range(start..end, "read_only = []");
        source
            .lines()
            .filter(|line| !line.starts_with("read_only_if_exists = "))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn declaration() -> PolicyDeclaration {
        PolicyDeclaration::parse(&Self::source()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn linux_device_paths_are_compiled_separately_from_file_grants() {
    let fixture = Fixture::new();
    let mut source = Fixture::source().parse::<toml::Value>().unwrap();
    let filesystem = source["filesystem"].as_table_mut().unwrap();
    filesystem.insert("devices_default".into(), "deny".into());
    filesystem.insert(
        "devices_allow".into(),
        toml::Value::Array(vec!["/dev/zero".into(), "/dev/null".into()]),
    );
    let declaration = PolicyDeclaration::parse(&toml::to_string(&source).unwrap()).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "test",
            &declaration,
            &fixture.context(),
            0,
            &JobRestrictions::default(),
        )
        .unwrap();
    assert_eq!(snapshot.fs().devices_default(), DevicesDefault::Deny);
    assert_eq!(
        snapshot.fs().devices_allow(),
        [PathBuf::from("/dev/null"), PathBuf::from("/dev/zero")],
    );
    assert!(snapshot.fs().readonly().is_empty());
    assert!(snapshot
        .fs()
        .writable()
        .iter()
        .all(|path| !path.starts_with("/dev")));
}

#[cfg(unix)]
#[test]
fn linux_device_tree_is_reserved_after_binding_and_alias_resolution() {
    let fixture = Fixture::new();
    let mut context = fixture.context();
    context.agent_root = PathBuf::from("/dev");
    std::os::unix::fs::symlink("/dev", context.workspace.join("alias")).unwrap();
    let compiler = PolicyCompiler::new(None);

    for path in ["${AGENT_ROOT}/null", "${WORKSPACE}/alias/null"] {
        let declaration = Fixture::filesystem_declaration(&[], &[path], &[]);
        let error = compiler
            .prepare(
                "test",
                &declaration,
                &context,
                0,
                &JobRestrictions::default(),
            )
            .unwrap_err();
        assert!(
            matches!(error, PolicyError::Invalid(msg) if msg.starts_with("filesystem.read_only_if_exists:"))
        );
    }

    let job = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_only: None,
            read_write: None,
            deny: vec![context.workspace.join("alias").to_str().unwrap().into()],
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let error = compiler
        .prepare("test", &Fixture::declaration(), &context, 0, &job)
        .unwrap_err();
    assert!(matches!(error, PolicyError::Invalid(msg) if msg.starts_with("job.filesystem.deny:")));
}

#[test]
fn required_binding_errors_precede_native_preparation() {
    let fixture = Fixture::new();
    let mut context = fixture.context();
    context.workspace = PathBuf::new();
    let error = PolicyCompiler::new(None)
        .prepare(
            "test",
            &Fixture::declaration(),
            &context,
            0,
            &JobRestrictions::default(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("WORKSPACE"));
    assert!(fs::read_dir(&fixture.0).unwrap().count() == 2);
}

#[test]
fn unused_default_cwd_requires_no_binding_and_task_expression_is_expanded() {
    let fixture = Fixture::new();
    let source = Fixture::source().replace(
        "working_directory = \"${WORKSPACE}\"",
        "working_directory = \"${AGENT_ROOT}\"",
    );
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let context = fixture.context();
    let compiler = PolicyCompiler::new(None);
    assert!(compiler
        .prepare(
            "test",
            &declaration,
            &context,
            0,
            &JobRestrictions::default()
        )
        .is_err());
    let snapshot = compiler
        .prepare_with_cwd(
            "test",
            &declaration,
            &context,
            0,
            &JobRestrictions::default(),
            Some(Path::new("${WORKSPACE}/limited")),
        )
        .unwrap();
    assert_eq!(
        snapshot.task_policy().unwrap().cwd,
        context.workspace.join("limited")
    );
}

#[test]
fn job_grants_can_narrow_but_cannot_introduce_a_new_path() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let declaration = Fixture::filesystem_declaration(&[], &[], &[]);
    let compiler = PolicyCompiler::new(None);
    let grant = |path: PathBuf| JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_only: None,
            read_write: Some(vec![path.to_str().unwrap().to_owned()]),
            deny: vec![],
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let limited = context.workspace.join("limited");
    let snapshot = compiler
        .prepare("test", &declaration, &context, 0, &grant(limited.clone()))
        .unwrap();
    assert_eq!(snapshot.fs().writable(), [limited]);
    let outside = fixture.0.join("outside");
    assert!(matches!(
        compiler.prepare("test", &declaration, &context, 0, &grant(outside)),
        Err(PolicyError::Invalid(message)) if message.contains("cannot grant access"),
    ));
}

#[test]
fn optional_readonly_is_resolved_after_job_narrowing_and_denies() {
    let fixture = Fixture::new();
    let mut context = fixture.context();
    context.agent_root = fixture.0.join("outside");
    let present = context.agent_root.join("present");
    let child = present.join("file");
    let missing = context.agent_root.join("missing");
    let denied = context.agent_root.join("denied");
    fs::create_dir(&present).unwrap();
    fs::write(&child, b"data").unwrap();
    fs::create_dir(&denied).unwrap();

    let declaration = Fixture::filesystem_declaration(
        &[],
        &[
            "${AGENT_ROOT}/present",
            "${AGENT_ROOT}/missing",
            "${AGENT_ROOT}/denied",
        ],
        &[&denied],
    );
    assert!(declaration.active_bindings().contains(&"AGENT_ROOT"));
    let compiler = PolicyCompiler::new(None);
    let snapshot = compiler
        .prepare(
            "test",
            &declaration,
            &context,
            0,
            &JobRestrictions::default(),
        )
        .unwrap();
    assert_eq!(snapshot.fs().readonly(), std::slice::from_ref(&present));
    assert_eq!(snapshot.fs().active_readonly_if_exists(), [present]);
    assert_eq!(
        snapshot.fs().missing_readonly_if_exists(),
        std::slice::from_ref(&missing)
    );

    let job = |paths: &[&Path]| JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_only: Some(
                paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect(),
            ),
            read_write: None,
            deny: vec![],
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let snapshot = compiler
        .prepare("test", &declaration, &context, 0, &job(&[&child, &missing]))
        .unwrap();
    assert_eq!(snapshot.fs().readonly(), std::slice::from_ref(&child));
    assert_eq!(snapshot.fs().active_readonly_if_exists(), [child]);
    assert_eq!(snapshot.fs().missing_readonly_if_exists(), [missing]);
    assert!(matches!(
        compiler.prepare(
            "test",
            &declaration,
            &context,
            0,
            &job(&[&context.agent_root])
        ),
        Err(PolicyError::Invalid(_))
    ));
}

#[cfg(unix)]
#[test]
fn optional_readonly_rejects_failed_traversal_and_dangling_symlinks() {
    let fixture = Fixture::new();
    let context = fixture.context();
    fs::write(context.workspace.join("file"), b"data").unwrap();
    std::os::unix::fs::symlink("missing", context.workspace.join("dangling")).unwrap();
    let compiler = PolicyCompiler::new(None);

    for (suffix, expected_error) in [
        ("file/child", std::io::ErrorKind::NotADirectory),
        ("dangling", std::io::ErrorKind::NotFound),
        ("dangling/child", std::io::ErrorKind::NotFound),
    ] {
        let declaration =
            Fixture::filesystem_declaration(&[], &[&format!("${{WORKSPACE}}/{suffix}")], &[]);
        let error = compiler
            .prepare(
                "test",
                &declaration,
                &context,
                0,
                &JobRestrictions::default(),
            )
            .unwrap_err();
        assert!(matches!(
            error,
            PolicyError::Io { path, source }
                if path == context.workspace.join(suffix) && source.kind() == expected_error
        ));
    }
}

#[test]
fn required_deferred_domain_fails_preparation_but_preserves_declaration() {
    let fixture = Fixture::new();
    let source = Fixture::source().replace(
        "\"capabilities.linux\", \"syscalls\"]",
        "\"capabilities.linux\", \"syscalls\", \"resources\"]",
    );
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    assert_eq!(declaration.document_hash().len(), 64);
    assert!(matches!(
        PolicyCompiler::new(None).prepare(
            "test",
            &declaration,
            &fixture.context(),
            0,
            &JobRestrictions::default()
        ),
        Err(PolicyError::Unsupported(_)),
    ));
}

#[derive(Debug)]
struct MockPlan {
    report: PreparationReport,
    effective: serde_json::Value,
    discarded: Arc<AtomicU32>,
}

impl PreparedTask for MockPlan {
    fn report(&self) -> &PreparationReport {
        &self.report
    }

    fn effective_policy(&self) -> &serde_json::Value {
        &self.effective
    }

    fn execute(self: Box<Self>, control: Arc<TaskControl>) -> Result<TaskOutcome, ExecutionError> {
        control.mark_started(42);
        Ok(TaskOutcome {
            pid: Some(42),
            reason: TerminationReason::Exited { code: 0 },
            exit_code: 0,
            stdout: b"mock".to_vec(),
            stderr: Vec::new(),
            elapsed: Duration::ZERO,
            queue_duration: Duration::ZERO,
            cleanup_completed: true,
            details: serde_json::Value::Null,
        })
    }

    fn discard(self: Box<Self>) -> Result<(), ExecutionError> {
        self.discarded.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Default)]
struct MockBackend {
    discarded: Arc<AtomicU32>,
    prepared: AtomicU32,
    probed: AtomicU32,
}

impl Backend for MockBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: "linux.process",
            boundary: Boundary::Process,
            cleanup_scope: CleanupScope::ProcessTree,
        }
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        self.probed.fetch_add(1, Ordering::Relaxed);
        Ok(BackendProbe {
            controls: [
                "identity",
                "filesystem",
                "isolation",
                "capabilities.linux",
                "syscalls",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), ControlSupport::Equivalent))
            .collect(),
            blockers: Vec::new(),
            details: serde_json::Value::Null,
        })
    }

    fn prepare(&self, _: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        self.prepared.fetch_add(1, Ordering::Relaxed);
        let descriptor = self.descriptor();
        Ok(Box::new(MockPlan {
            report: PreparationReport {
                backend: descriptor.id,
                cleanup_scope: descriptor.cleanup_scope,
                controls: self.probe()?.controls,
                details: serde_json::Value::Null,
            },
            effective: serde_json::json!({"revision": 1}),
            discarded: Arc::clone(&self.discarded),
        }))
    }
}

#[test]
fn runtime_shares_hash_and_lifecycle_without_a_native_backend() {
    let fixture = Fixture::new();
    let mut source: toml::Table = Fixture::source()
        .replace("TMPDIR = \"${SANDBOX_TMP}\"\n", "")
        .replace(", \"${SANDBOX_TMP}\"", "")
        .parse()
        .unwrap();
    assert!(source.remove("exec_rules").is_some());
    let declaration = PolicyDeclaration::parse(&toml::to_string(&source).unwrap()).unwrap();
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .prepare(
                "test",
                &declaration,
                &fixture.context(),
                7,
                &JobRestrictions::default(),
            )
            .unwrap(),
    );
    let discarded = Arc::new(AtomicU32::new(0));
    let registry = BackendRegistry::new(vec![Arc::new(MockBackend {
        discarded: Arc::clone(&discarded),
        ..MockBackend::default()
    })])
    .unwrap();
    let runtime = Runtime::new(registry).unwrap();
    let first = runtime
        .prepare(&JobSpec::new(Arc::clone(&snapshot), ["one"]))
        .unwrap();
    let second = runtime
        .prepare(&JobSpec::new(snapshot, ["two", "argument"]))
        .unwrap();
    assert_eq!(first.policy_hash(), second.policy_hash());
    assert_eq!(second.document_hash(), declaration.document_hash());
    let policy_hash = second.policy_hash().to_owned();
    first.discard().unwrap();
    let handle = runtime.execute(second).unwrap();
    let result = runtime.wait(&handle, Duration::from_secs(1)).unwrap();
    assert_eq!(result.profile_hash, policy_hash);
    assert_eq!(result.generation, 7);
    assert_eq!(result.stdout, b"mock");
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
    assert_eq!(discarded.load(Ordering::Relaxed), 1);
    runtime.shutdown().unwrap();
}

#[test]
fn exec_rules_reject_before_backend_selection_and_preparation() {
    let fixture = Fixture::new();
    let mut source: toml::Table = Fixture::source()
        .replace("TMPDIR = \"${SANDBOX_TMP}\"\n", "")
        .replace(", \"${SANDBOX_TMP}\"", "")
        .parse()
        .unwrap();
    let exec_rules: toml::Table = r#"
default = "deny"
denylist = [["echo", "blocked", "*"]]
allowlist = [["echo", "*"]]
"#
    .parse()
    .unwrap();
    source.insert("exec_rules".into(), exec_rules.into());
    let declaration = PolicyDeclaration::parse(&toml::to_string(&source).unwrap()).unwrap();
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .prepare(
                "test",
                &declaration,
                &fixture.context(),
                7,
                &JobRestrictions::default(),
            )
            .unwrap(),
    );
    let backend = Arc::new(MockBackend::default());
    let registry = BackendRegistry::new(vec![backend.clone()]).unwrap();
    let runtime = Runtime::new(registry).unwrap();

    for (argv, expected_index, reason) in [
        (
            ["echo", "blocked", "private value"],
            Some(0),
            "exec_rules.denylist[0]",
        ),
        (
            ["unknown", "unused", "private value"],
            None,
            "exec_rules.default",
        ),
    ] {
        let error = runtime
            .prepare(&JobSpec::new(Arc::clone(&snapshot), argv))
            .err()
            .expect("the command permission must reject the task");
        assert_eq!(error.exit_code(), 126);
        assert!(
            matches!(error, ExecutionError::CommandPermissionDenied { rule_index }
            if rule_index == expected_index)
        );
        let message = error.to_string();
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("private value"), "{message}");
        assert_eq!(backend.probed.load(Ordering::Relaxed), 0);
        assert_eq!(backend.prepared.load(Ordering::Relaxed), 0);
    }
    let diagnostics = runtime.inspect_policy(Arc::clone(&snapshot)).unwrap();
    assert_eq!(diagnostics.enforcement.backend, "linux.process");
    assert!(!diagnostics.policy_hash.is_empty());
    assert_eq!(backend.prepared.load(Ordering::Relaxed), 1);
    assert_eq!(backend.discarded.load(Ordering::Relaxed), 1);

    let argv_job = JobSpec::new(Arc::clone(&snapshot), ["echo", "two words"]);
    runtime.prepare(&argv_job).unwrap().discard().unwrap();
    assert_eq!(backend.prepared.load(Ordering::Relaxed), 2);

    let mut python_job = JobSpec::new(snapshot, std::iter::empty::<&str>());
    python_job.python = Some(PythonJob::Code {
        code: "pass".into(),
    });
    runtime.prepare(&python_job).unwrap().discard().unwrap();
    assert_eq!(backend.prepared.load(Ordering::Relaxed), 3);
    runtime.shutdown().unwrap();
}

#[test]
fn policy_hash_includes_managed_network_rules() {
    let fixture = Fixture::new();
    let network = |host: &str| {
        format!(
            r#"
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true
[network.egress]
default = "allowlist"
[[network.egress.allow]]
id = "api"
hosts = ["{host}"]
cidrs = []
ports = [443]
protocols = ["tcp"]
inspection = "l7"
enforcement = "host"
[network.tls]
mode = "authorized_termination"
[network.http]
rules = []
"#
        )
    };
    let snapshot = |host: &str| {
        let declaration =
            PolicyDeclaration::parse(&format!("{}\n{}", Fixture::source(), network(host))).unwrap();
        Arc::new(
            PolicyCompiler::new(None)
                .prepare(
                    "network-hash",
                    &declaration,
                    &fixture.context(),
                    1,
                    &JobRestrictions::default(),
                )
                .unwrap(),
        )
    };
    let registry = BackendRegistry::new(vec![Arc::new(MockBackend::default())]).unwrap();
    let runtime = Runtime::new(registry).unwrap();
    let first = runtime
        .prepare(&JobSpec::new(snapshot("a.example.com"), ["one"]))
        .unwrap();
    let second = runtime
        .prepare(&JobSpec::new(snapshot("b.example.com"), ["one"]))
        .unwrap();
    assert_ne!(first.policy_hash(), second.policy_hash());
    first.discard().unwrap();
    second.discard().unwrap();
    runtime.shutdown().unwrap();
}

#[test]
fn linux_policy_rejects_unsupported_operations_before_backend_prepares() {
    let fixture = Fixture::new();
    let compiler = PolicyCompiler::new(None);
    let registry = BackendRegistry::new(vec![Arc::new(MockBackend::default())]).unwrap();
    let runtime = Runtime::new(registry).unwrap();

    for selected in ["linux.process", "auto"] {
        let source = Fixture::source()
            .replace(
                "backend = \"linux.process\"",
                &format!("backend = {selected:?}"),
            )
            .replace("TMPDIR = \"${SANDBOX_TMP}\"\n", "")
            .replace(", \"${SANDBOX_TMP}\"", "");
        for (section, value, field) in [
            ("[execution]", "exec_paths = []", "execution.exec_paths"),
            (
                "[execution]",
                "allow_child_processes = false",
                "execution.allow_child_processes = false",
            ),
        ] {
            let restricted = source.replace(section, &format!("{section}\n{value}"));
            let declaration = PolicyDeclaration::parse(&restricted).unwrap();
            let snapshot = compiler
                .prepare(
                    "test",
                    &declaration,
                    &fixture.context(),
                    0,
                    &JobRestrictions::default(),
                )
                .unwrap();
            let error = runtime
                .prepare(&JobSpec::new(Arc::new(snapshot), ["one"]))
                .err()
                .expect("an unsupported operation must reject the task");
            assert!(
                matches!(error, ExecutionError::Unsupported(ref reason)
                if reason == &format!("linux.process cannot enforce {field}")),
                "{error}"
            );
        }
    }
    runtime.shutdown().unwrap();
}

#[test]
fn windows_read_narrowing_preserves_workspace_readonly_carveouts() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let protected = context.workspace.join(".agents");
    fs::create_dir(&protected).unwrap();
    let declaration = PolicyDeclaration::parse(include_str!(
        "../../../profiles/windows/tool-execution.toml"
    ))
    .unwrap();
    let job = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_only: Some(Vec::new()),
            read_write: None,
            deny: Vec::new(),
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let snapshot = PolicyCompiler::new(None)
        .prepare("windows-review", &declaration, &context, 0, &job)
        .unwrap();
    assert!(snapshot.fs().readonly().contains(&protected));
    assert!(snapshot.fs().writable().contains(&context.workspace));
}

#[test]
fn job_narrowing_preserves_profile_readonly_carveouts() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let protected = context.workspace.join("limited");
    let declaration = Fixture::filesystem_declaration(&[&protected], &[], &[]);
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "narrowed",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(snapshot.fs().readonly().contains(&protected));
    assert!(snapshot.fs().writable().contains(&context.workspace));
}

#[test]
fn job_narrowing_cannot_promote_profile_readonly_path() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let protected = context.workspace.join("limited");
    let declaration = Fixture::filesystem_declaration(&[&protected], &[], &[]);
    let error = PolicyCompiler::new(None)
        .prepare(
            "promoted",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    read_write: Some(vec![protected.display().to_string()]),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("read-only"),
        "unexpected error: {error}"
    );
}

#[test]
fn job_narrowing_ignores_excluded_git_worktree_optional_path() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let src = context.workspace.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(context.workspace.join(".git"), b"gitdir: /tmp/real-git\n").unwrap();
    let declaration = Fixture::filesystem_declaration(&[], &["${WORKSPACE}/.git/config"], &[]);
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "worktree",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    read_write: Some(vec![src.display().to_string()]),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(snapshot.fs().writable().contains(&src));
    assert!(!snapshot
        .fs()
        .readonly()
        .contains(&context.workspace.join(".git/config")));
}

#[test]
fn job_narrowing_only_readonly_ignores_excluded_git_worktree_optional_path() {
    let fixture = Fixture::new();
    let context = fixture.context();
    fs::write(context.workspace.join(".git"), b"gitdir: /tmp/real-git\n").unwrap();
    let declaration = Fixture::filesystem_declaration(&[], &["${WORKSPACE}/.git/config"], &[]);
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "worktree-readonly",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(snapshot.fs().writable().contains(&context.workspace));
    assert!(!snapshot
        .fs()
        .readonly()
        .contains(&context.workspace.join(".git/config")));
}

#[test]
fn job_narrowing_ignores_excluded_optional_path_outside_final_writable() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let src = context.workspace.join("src");
    fs::create_dir(&src).unwrap();
    let blocker = context.workspace.join("not-a-dir");
    fs::write(&blocker, b"file").unwrap();
    let declaration = Fixture::filesystem_declaration(&[], &["${WORKSPACE}/not-a-dir/config"], &[]);
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "excluded",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    read_write: Some(vec![src.display().to_string()]),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(snapshot.fs().writable().contains(&src));
    assert!(!snapshot.fs().readonly().contains(&blocker.join("config")));
}

#[cfg(unix)]
#[test]
fn job_narrowing_does_not_inspect_denied_dangling_optional_path() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let private = context.workspace.join("private");
    fs::create_dir(&private).unwrap();
    let dangling = private.join("dangling");
    std::os::unix::fs::symlink("missing-target", &dangling).unwrap();
    let source = Fixture::source()
        .replace(
            "read_only = []",
            "read_only = []\nread_only_if_exists = [\"${WORKSPACE}/private/dangling\"]",
        )
        .replacen("deny = []", "deny = [\"${WORKSPACE}/private\"]", 1);
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "denied",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(!snapshot.fs().readonly().contains(&dangling));
}

#[cfg(unix)]
#[test]
fn job_narrowing_restores_symlink_alias_carveout() {
    let fixture = Fixture::new();
    let mut context = fixture.context();
    context.agent_root = fixture.0.join("outside");
    let link = context.agent_root.join("link");
    std::os::unix::fs::symlink(context.workspace.join("limited"), &link).unwrap();
    let source =
        Fixture::source().replace("read_only = []", "read_only = [\"${AGENT_ROOT}/link\"]");
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "alias",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(snapshot.fs().readonly().contains(&link));
    assert!(snapshot.fs().writable().contains(&context.workspace));
}

#[cfg(unix)]
#[test]
fn job_narrowing_skips_symlink_alias_outside_writable_carveout() {
    let fixture = Fixture::new();
    let mut context = fixture.context();
    context.agent_root = fixture.0.join("outside");
    let link = context.agent_root.join("escape");
    std::os::unix::fs::symlink(fixture.0.join("outside"), &link).unwrap();
    let source =
        Fixture::source().replace("read_only = []", "read_only = [\"${AGENT_ROOT}/escape\"]");
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "alias-outside",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(!snapshot.fs().readonly().contains(&link));
    assert!(snapshot.fs().writable().contains(&context.workspace));
}

#[test]
fn narrowed_profile_readonly_can_be_upgraded_by_explicit_add_read_write() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let protected = context.workspace.join("limited");
    let declaration = Fixture::filesystem_declaration(&[&protected], &[], &[]);
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "upgraded",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(Vec::new()),
                    add_read_write: vec![protected.display().to_string()],
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            },
        )
        .unwrap();
    assert!(snapshot.fs().writable().contains(&protected));
    assert!(!snapshot.fs().readonly().contains(&protected));
    assert!(snapshot
        .fs()
        .added()
        .iter()
        .any(|entry| entry.path == protected));
}

#[cfg(unix)]
#[test]
fn writable_grants_cannot_resolve_to_the_host_root_through_a_symlink() {
    let fixture = Fixture::new();
    let alias = fixture.0.join("root-alias");
    std::os::unix::fs::symlink("/", &alias).unwrap();
    let compiler = PolicyCompiler::new(None);
    let job = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            add_read_write: vec![alias.to_str().unwrap().to_owned()],
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let result = compiler.prepare("test", &Fixture::declaration(), &fixture.context(), 0, &job);
    assert!(matches!(result, Err(PolicyError::Invalid(message)) if message.contains("host root")));
}

#[cfg(unix)]
#[test]
fn linux_root_grant_is_explicit_and_requires_existing_denies() {
    let fixture = Fixture::new();
    let mut context = fixture.context();
    let compiler = PolicyCompiler::new(None);
    let prepare = |source: &str, context: &CompileContext| {
        let declaration = PolicyDeclaration::parse(source).unwrap();
        compiler.prepare(
            "test",
            &declaration,
            context,
            0,
            &JobRestrictions::default(),
        )
    };
    let regular = Fixture::source().replacen("deny = []", r#"deny = ["${WORKSPACE}/secret"]"#, 1);
    let root = regular.replace(
        r#"read_write = ["${WORKSPACE}", "${SANDBOX_TMP}"]"#,
        r#"read_write = ["/"]"#,
    );
    assert_eq!(
        prepare(&regular, &context)
            .unwrap()
            .fs()
            .missing_denies()
            .len(),
        1
    );
    assert!(prepare(&root, &context)
        .unwrap_err()
        .to_string()
        .contains("secret"));
    fs::write(context.workspace.join("secret"), b"fixture").unwrap();
    assert!(prepare(&regular, &context).is_err());
    assert_eq!(prepare(&root, &context).unwrap().fs().deny().len(), 1);
    context.workspace = PathBuf::from("/");
    assert!(prepare(&Fixture::source(), &context).is_err());
}

#[cfg(unix)]
#[test]
fn root_narrowing_keeps_readonly_and_explicit_additions_respect_deny() {
    let fixture = Fixture::new();
    let context = fixture.context();
    let path = context.workspace.join("limited");
    let secret = path.join("secret");
    fs::write(&secret, b"fixture").unwrap();
    let source = Fixture::source()
        .replace(
            r#"read_write = ["${WORKSPACE}", "${SANDBOX_TMP}"]"#,
            r#"read_write = ["/"]"#,
        )
        .replace("read_only = []", r#"read_only = ["${WORKSPACE}/limited"]"#)
        .replacen("deny = []", r#"deny = ["${WORKSPACE}/limited/secret"]"#, 1);
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let prepare = |fs| {
        PolicyCompiler::new(None).prepare(
            "test",
            &declaration,
            &context,
            0,
            &JobRestrictions {
                filesystem: Some(fs),
                ..Default::default()
            },
        )
    };
    let mut job = JobFilesystemRestrictions {
        read_only: Some(vec![]),
        ..Default::default()
    };
    assert!(prepare(job.clone())
        .unwrap()
        .fs()
        .readonly()
        .contains(&path));
    job.read_write = Some(vec![path.display().to_string()]);
    assert!(prepare(job.clone()).is_err());
    job.read_write = None;
    job.add_read_write = vec![path.display().to_string(), secret.display().to_string()];
    let policy = prepare(job.clone()).unwrap();
    assert!(policy.fs().writable().contains(&path));
    assert!(!policy.fs().writable().contains(&secret));
    assert_eq!(policy.fs().deny().len(), 1);
    job.add_read_write = vec!["/".into()];
    assert!(prepare(job).is_err());

    let narrowed = JobFilesystemRestrictions {
        read_write: Some(vec![context.workspace.display().to_string()]),
        ..Default::default()
    };
    assert_eq!(
        prepare(narrowed.clone()).unwrap().fs().deny()[0].resolved,
        secret
    );
    fs::remove_file(&secret).unwrap();
    let error = prepare(narrowed).unwrap_err();
    assert!(error.to_string().contains("target missing"), "{error}");
}
