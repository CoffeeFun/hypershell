#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Verify externally observable JSONL audit evidence, including failed launches.

use hypershell_backend_linux::capabilities::{self, ProbeReport};
use serde_json::Value;
use std::{
    fs,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{symlink, DirBuilderExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

fn probe() -> &'static ProbeReport {
    static PROBE: OnceLock<ProbeReport> = OnceLock::new();
    PROBE.get_or_init(|| capabilities::probe().expect("probe audit test kernel"))
}

fn kernel() -> Option<&'static ProbeReport> {
    let probe = probe();
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_AUDIT_CGROUP").is_none()
            || (probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok && probe.cgroup_writable),
        "required audit test lacks mandatory isolation or actual cgroup delegation: {probe:?}"
    );
    if unsafe { libc::geteuid() } != 0
        && probe.cgroup_writable
        && probe.namespace_ok
        && probe.nnp_ok
        && probe.seccomp_ok
    {
        Some(probe)
    } else {
        eprintln!("SKIP reason=namespace/NNP/seccomp unavailable; report={probe:?}");
        None
    }
}

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
    limits: std::cell::Cell<(u64, u64)>,
    audit: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::new_in(std::env::temp_dir())
    }

    fn new_in(parent: PathBuf) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = parent.join(format!(
            "hypershell-audit-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        for directory in ["home", "config", "automatic"] {
            fs::create_dir(root.join(directory)).unwrap();
        }
        let fixture = Self {
            profile: root.join("audit.toml"),
            limits: std::cell::Cell::new((5000, 1048576)),
            audit: root.join("audit.jsonl"),
            root,
        };
        fixture.profile(5000, 1048576);
        fixture
    }

    fn profile(&self, timeout: u64, max_output_bytes: u64) {
        self.limits.set((timeout, max_output_bytes));
        let source = include_str!("../../../profiles/python-code.toml");
        fs::write(&self.profile, source).unwrap();
    }

    // External resource management does not require writable cgroup delegation.
    fn external(stderr_max: &str, require_notify: bool) -> Option<Self> {
        Self::external_in(std::env::temp_dir(), stderr_max, require_notify)
    }

    fn external_in(parent: PathBuf, stderr_max: &str, require_notify: bool) -> Option<Self> {
        let p = probe();
        if unsafe { libc::geteuid() } == 0
            || !(p.namespace_ok && p.nnp_ok && p.seccomp_ok)
            || (require_notify && !p.listener_ok)
        {
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
                "missing prerequisites for external audit (require_notify={require_notify}): {p:?}"
            );
            eprintln!("SKIP external audit: requires non-root, isolation and seccomp (require_notify={require_notify}): {p:?}");
            return None;
        }
        let fixture = Self::new_in(parent);
        let base = include_str!("../../../profiles/python-code.toml");
        let start = base.find("[resources]").unwrap();
        let end = start + base[start..].find("[execution]").unwrap();
        fs::write(
            &fixture.profile,
            format!(
                "{}[resources]\nmode = \"external\"\nwall_time = \"unlimited\"\nstdout_max = \"0B\"\nstderr_max = {stderr_max:?}\n\n{}",
                &base[..start], &base[end..]
            ),
        )
        .unwrap();
        Some(fixture)
    }

    fn command(&self, subcommand: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("TMPDIR", self.root.join("automatic"))
            .arg(subcommand);
        if subcommand == "run" {
            command.arg("--workspace").arg(&self.root);
        }
        command
    }

    fn run(&self) -> Command {
        let mut command = self.command("run");
        command
            .arg("--profile")
            .arg(&self.profile)
            .arg("--audit-log")
            .arg(&self.audit);
        let (timeout, output) = self.limits.get();
        command
            .arg("--timeout-ms")
            .arg(timeout.to_string())
            .arg("--max-output-bytes")
            .arg(output.to_string());
        command
    }

    fn default_log_run(&self) -> Command {
        let workspace = self.root.join("work");
        fs::create_dir_all(&workspace).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .env("XDG_STATE_HOME", self.root.join("state"))
            .arg("run")
            .arg("--workspace")
            .arg(workspace)
            .arg("--profile")
            .arg(&self.profile);
        command
    }

    fn shell(&self, script: &str) -> Command {
        let mut command = self.run();
        command.args(["--", "/bin/sh", "-c", script]);
        command
    }

    fn events(&self) -> Vec<Value> {
        parse(&fs::read(&self.audit).expect("audit file exists"))
    }

    fn cleaned(&self) {
        assert_eq!(
            fs::read_dir(self.root.join("automatic")).unwrap().count(),
            0
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn parse(bytes: &[u8]) -> Vec<Value> {
    assert!(
        bytes.ends_with(b"\n"),
        "audit requires complete JSONL records"
    );
    String::from_utf8_lossy(bytes)
        .lines()
        .map(|line| serde_json::from_str(line).expect("each audit line is a JSON object"))
        .collect()
}

fn code(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn named<'a>(events: &'a [Value], name: &str) -> &'a Value {
    let matches: Vec<_> = events
        .iter()
        .filter(|event| event["event"] == name)
        .collect();
    assert_eq!(matches.len(), 1, "expected one {name}: {events:#?}");
    matches[0]
}

fn absent(events: &[Value], name: &str) {
    assert!(
        events.iter().all(|event| event["event"] != name),
        "unexpected {name}: {events:#?}"
    );
}

fn envelope(events: &[Value], scope: &str) {
    assert!(!events.is_empty());
    let hypershell_pid = events[0]["hypershell_pid"].as_u64().expect("runtime PID");
    assert!(hypershell_pid > 0);
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event["schema"], 1);
        assert_eq!(event["sequence"], (index + 1) as u64);
        assert_eq!(event["module"], "sandbox");
        assert_eq!(event["type"], "audit");
        assert!(event.get("runtime_pid").is_none());
        assert_eq!(event["scope"], scope);
        assert_eq!(
            event["category"],
            if event["source"] == "syscall-denials" {
                "diagnostic"
            } else {
                "base"
            }
        );
        let current = event["timestamp_ms"]
            .as_u64()
            .expect("wall-clock milliseconds");
        assert!(current > 0);
        assert_eq!(event["hypershell_pid"], hypershell_pid);
    }
}

fn launch_evidence(events: &[Value]) {
    envelope(events, "run");
    let policy = named(events, "PolicyApplied");
    let started = named(events, "SandboxStarted");
    let exited = named(events, "SandboxExited");
    let sequence = |event: &Value| event["sequence"].as_u64().unwrap();
    assert!(sequence(named(events, "ProbeResult")) < sequence(policy));
    assert!(sequence(policy) < sequence(started));
    assert!(sequence(started) < sequence(exited));
    for event in [policy, started, exited] {
        assert!(event["generation"].as_u64().is_some_and(|value| value >= 1));
        assert_eq!(event["generation"], policy["generation"]);
        assert!(event["policy_hash"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert_eq!(event["policy_hash"], policy["policy_hash"]);
    }
    assert!(!started["job_id"].is_null());
    assert_eq!(started["job_id"], exited["job_id"]);
    assert!(started["pid"].as_u64().is_some_and(|value| value > 0));
}

const HANDLED_DENIAL: &str = r#"
import os
try:
    os.setpgid(0, 0)
except PermissionError as error:
    print(error.errno)
"#;

// A workload may handle EPERM and exit successfully. Check both sides of that boundary.
fn run_denial(fixture: &Fixture, flags: &[&str]) -> Value {
    let mut command = fixture.run();
    command
        .env("HOSTNAME", "spoofed-from-env")
        .args(flags)
        .args(["--", "/usr/bin/python3", "-I", "-S", "-c", HANDLED_DENIAL]);
    let output = bounded_output(command);
    code(&output, 0);
    assert_eq!(output.stdout, format!("{}\n", libc::EPERM).as_bytes());
    let events = fixture.events();
    launch_evidence(&events);
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    for event in &events {
        assert_eq!(event["hostname"], hostname.trim_end());
        assert_eq!(
            event.get("system").is_some(),
            event["event"] == "ProbeResult"
        );
    }
    let exit = named(&events, "SandboxExited");
    assert_eq!(exit["exit_code"], 0);
    fixture.cleaned();
    exit.clone()
}

#[test]
fn denial_audit_keeps_policy_evidence_without_creating_an_empty_log() {
    let Some(fixture) = Fixture::external("1MiB", true) else {
        return;
    };
    let mut command = fixture.run();
    command.args(["--", "/usr/bin/python3", "-I", "-S", "-c", "pass"]);
    code(&bounded_output(command), 0);
    let events = fixture.events();
    let policy = named(&events, "PolicyApplied");
    let report = &policy["preparation"]["details"];
    let detail = &policy["audit_detail"];
    let summary = &detail["filesystem"];
    assert_eq!(detail["decision"], "prepared");
    assert_eq!(summary["isolation"], report["filesystem_isolation"]);
    assert_eq!(
        summary["directory_grants"],
        report["directory_grants"].as_array().unwrap().len()
    );
    assert_eq!(
        summary["masked"],
        report["filesystem_deny"]["masked"]
            .as_array()
            .unwrap()
            .len()
    );
    for key in ["landlock_enabled", "observed_abi", "enforced_abi"] {
        assert!(!report[key].is_null(), "{key}");
        assert!(summary.get(key).is_none(), "{key}");
    }
    assert!(detail.get("session").is_none());
    let stats = &named(&events, "SandboxExited")["audit_detail"]["seccomp_notify"];
    assert_eq!(stats["active"], true);
    assert_eq!(stats["sent"], 0);
    assert!(stats["error"].is_null());
    assert!(!fixture.root.join("diagnostics.jsonl").exists());
    fixture.cleaned();
}

#[test]
fn audit_policy_matrix() {
    for enabled in [false, true] {
        for denied in [false, true] {
            let Some(fixture) = Fixture::external("1MiB", enabled && denied) else {
                return;
            };
            let mut profile = fs::read_to_string(&fixture.profile)
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            profile["audit"]["enabled"] = toml_edit::value(enabled);
            profile["audit"]["record_denied"] = toml_edit::value(denied);
            fs::write(&fixture.profile, profile.to_string()).unwrap();
            if enabled {
                let exit = run_denial(&fixture, &[]);
                let stats = &exit["audit_detail"]["seccomp_notify"];
                assert_eq!(stats["requested"], true);
                assert_eq!(stats["active"], denied);
                if !denied {
                    assert_eq!(stats["error"], "disabled by audit policy");
                }
            } else {
                let output = fixture.shell("printf ok").output().unwrap();
                code(&output, 0);
                assert_eq!(output.stdout, b"ok");
                assert!(!fixture.audit.exists());
            }
            assert!(!fixture.root.join("diagnostics.jsonl").exists());
            if enabled {
                assert_eq!(
                    fixture
                        .events()
                        .iter()
                        .any(|r| r["event"] == "SyscallDenied"),
                    denied
                );
            }
            assert!(!fixture.root.join("state").exists());
        }
    }
}

#[test]
fn audit_preserves_existing_events() {
    let Some(fixture) = Fixture::external("1MiB", false) else {
        return;
    };
    let mut profile = fs::read_to_string(&fixture.profile)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    for flag in [
        "record_allowed",
        "record_process_events",
        "record_network_events",
    ] {
        let old = profile["audit"][flag].as_bool().unwrap();
        profile["audit"][flag] = toml_edit::value(!old);
        fs::write(&fixture.profile, profile.to_string()).unwrap();
        let output = fixture.shell("exit 7").output().unwrap();
        code(&output, 7);
        let events = fixture.events();
        launch_evidence(&events);
        assert_eq!(
            named(&events, "PolicyApplied")["audit_detail"]["decision"],
            "prepared"
        );
        assert_eq!(named(&events, "SandboxExited")["exit_code"], 7);
        fs::remove_file(&fixture.audit).unwrap();
        profile["audit"][flag] = toml_edit::value(old);
    }
}

#[test]
fn denial_audit_correlates_a_handled_rejection_with_the_job() {
    let Some(fixture) = Fixture::external("1MiB", true) else {
        return;
    };
    let exit = run_denial(&fixture, &[]);
    let stats = &exit["audit_detail"]["seccomp_notify"];
    assert_eq!(stats["requested"], true);
    assert_eq!(stats["active"], true, "{stats}");
    assert_eq!(stats["sent"], 1);
    assert_eq!(stats["written"], 1);
    assert_eq!(stats["unwritten"], 0);
    assert!(stats["error"].is_null());
    assert!(!fixture.root.join("diagnostics.jsonl").exists());
    assert_eq!(
        fs::metadata(&fixture.audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let records = fixture.events();
    let decision = named(&records, "SyscallDenied");
    assert_eq!(decision["source"], "syscall-denials");
    assert!(decision["sequence"].as_u64().unwrap() < exit["sequence"].as_u64().unwrap());
    for key in ["hypershell_pid", "job_id", "policy_hash"] {
        assert_eq!(decision[key], exit[key], "{key}");
    }
    let data = &decision["data"];
    assert!(data["tid"].as_u64().is_some_and(|tid| tid > 0));
    assert_eq!(data["mechanism"], "seccomp");
    assert_eq!(data["syscall"], "setpgid");
    assert_eq!(data["target"], serde_json::json!({"pid": 0, "pgid": 0}));
    assert!(data["process_name"].is_string());
    assert_eq!(data["target_process_name"], data["process_name"]);
    assert_eq!(data["rule"], "noninteractive");
    assert_eq!(data["errno"], libc::EPERM);
    assert_eq!(data["reply_status"], "sent");
    assert_eq!(data["count"], 1);
}

#[test]
fn denial_audit_distinguishes_caller_target_and_group() {
    let Some(fixture) = Fixture::external("1MiB", true) else {
        return;
    };
    let script = r#"
import errno, os, subprocess
with subprocess.Popen(['/bin/sh', '-c', 'read line'], stdin=subprocess.PIPE) as child:
    try:
        for operation in (lambda: os.setpgid(child.pid, 0), lambda: os.kill(0, 0)):
            try:
                operation()
            except PermissionError as error:
                assert error.errno == errno.EPERM
            else:
                raise AssertionError('unexpectedly allowed')
        print(child.pid)
    finally:
        child.communicate(b'done\n')
"#;
    let mut command = fixture.run();
    command.args(["--", "/usr/bin/python3", "-I", "-S", "-c", script]);
    let output = bounded_output(command);
    code(&output, 0);
    let child: u32 = std::str::from_utf8(&output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let records = fixture.events();
    let data = |name: &str| {
        &records
            .iter()
            .find(|r| r["data"]["syscall"] == name)
            .unwrap()["data"]
    };
    let target = data("setpgid");
    assert_eq!(target["target"]["pid"], child);
    let shell = fs::canonicalize("/bin/sh").unwrap();
    let name = target["target_process_name"]
        .as_str()
        .expect("target process");
    assert!(
        name == "sh" || name == shell.file_name().unwrap(),
        "{target}"
    );
    assert_ne!(target["process_name"], name);
    assert!(data("kill").get("target_process_name").is_none());
    fixture.cleaned();
}

#[test]
fn denial_audit_with_restartable_timer_signals_preserves_eperm() {
    let Some(fixture) = Fixture::external("1MiB", true) else {
        return;
    };
    // Older kernels depend on SA_RESTART while the notification is queued.
    let script = r#"
import errno, os, signal
signal.signal(signal.SIGALRM, lambda *_: None)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, 0.001, 0.001)
try:
    for _ in range(256):
        try:
            os.setpgid(0, 0)
        except PermissionError as error:
            assert error.errno == errno.EPERM
        else:
            raise AssertionError("setpgid unexpectedly allowed")
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
"#;
    let mut command = fixture.run();
    command.args(["--", "/usr/bin/python3", "-I", "-S", "-c", script]);
    code(&bounded_output(command), 0);
    let events = fixture.events();
    let stats = &named(&events, "SandboxExited")["audit_detail"]["seccomp_notify"];
    assert_eq!(stats["active"], true, "{stats}");
    // A restarted syscall can produce more than one notification.
    assert!(stats["sent"].as_u64().unwrap() >= 256, "{stats}");
    assert_eq!(stats["sent"], stats["written"]);
    assert_eq!(stats["failed"], 0);
    fixture.cleaned();
}

#[test]
fn denial_audit_opt_out_keeps_kernel_denial_and_main_audit() {
    let Some(fixture) = Fixture::external("1MiB", false) else {
        return;
    };
    let exit = run_denial(&fixture, &["--no-seccomp-notify"]);
    let stats = &exit["audit_detail"]["seccomp_notify"];
    assert_eq!(stats["requested"], false);
    assert_eq!(stats["active"], false);
    assert!(stats["error"].is_null());
    assert_eq!(stats["sent"], 0);
    assert!(!fixture.root.join("diagnostics.jsonl").exists());
}

#[test]
fn denial_audit_leaves_legacy_file_untouched() {
    let Some(fixture) = Fixture::external("1MiB", true) else {
        return;
    };
    let path = fixture.root.join("diagnostics.jsonl");
    fs::write(&path, b"previous run\n").unwrap();
    let exit = run_denial(&fixture, &[]);
    let stats = &exit["audit_detail"]["seccomp_notify"];
    assert_eq!(stats["active"], true, "{stats}");
    assert_eq!(stats["sent"], 1);
    assert_eq!(stats["written"], 1);
    assert_eq!(stats["unwritten"], 0);
    assert!(stats["error"].is_null());
    named(&fixture.events(), "SyscallDenied");
    assert_eq!(fs::read(path).unwrap(), b"previous run\n");
}

#[test]
fn fast_success_has_ordered_correlated_audit_without_payload_or_secrets() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .shell("printf 'payload-out'; printf 'payload-err' >&2")
        .env("HYPERSHELL_PRIVATE_TOKEN", "unlogged-secret")
        .arg("unlogged-argv")
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"payload-out");
    assert_eq!(output.stderr, b"payload-err");
    let events = fixture.events();
    launch_evidence(&events);
    assert_eq!(named(&events, "SandboxExited")["exit_code"], 0);
    let text = fs::read_to_string(&fixture.audit).unwrap();
    for secret in [
        "payload-out",
        "payload-err",
        "unlogged-secret",
        "unlogged-argv",
        "HYPERSHELL_PRIVATE_TOKEN",
    ] {
        assert!(!text.contains(secret), "audit leaked {secret}");
    }
    assert_eq!(
        fs::metadata(&fixture.audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fixture.cleaned();
}

#[test]
fn audit_file_appends_instead_of_truncating_previous_invocations() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    code(
        &fixture.run().args(["--", "/bin/true"]).output().unwrap(),
        0,
    );
    assert_eq!(
        fs::metadata(&fixture.audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let first = fs::read(&fixture.audit).unwrap();
    code(
        &fixture.run().args(["--", "/bin/false"]).output().unwrap(),
        1,
    );
    let both = fs::read(&fixture.audit).unwrap();
    assert!(both.starts_with(&first));
    let later = parse(&both[first.len()..]);
    launch_evidence(&later);
    assert_eq!(named(&later, "SandboxExited")["exit_code"], 1);
    fixture.cleaned();
}

#[test]
fn enabled_uses_private_run_dir() {
    // Default storage checks every ancestor. TMPDIR itself may be group writable.
    let Some(fixture) = Fixture::external_in("/tmp".into(), "1MiB", false) else {
        return;
    };
    let mut command = fixture.default_log_run();
    command.args(["--", "/bin/true"]);
    let root = fixture.root.join("state/hypershell/logs");
    for _ in 0..2 {
        let output = command.output().unwrap();
        code(&output, 0);
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    let runs = fs::read_dir(root)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(runs.len(), 2);
    for run in runs {
        let path = run.path().join("hypershell_log.jsonl");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(run.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        launch_evidence(&parse(&fs::read(path).unwrap()));
        assert!(!run.path().join("diagnostics.jsonl").exists());
    }
}

#[test]
#[ignore = "creates 6950 private run directories with audit records"]
fn many_prior_runs_preserve_short_task_events() {
    let Some(fixture) = Fixture::external_in("/tmp".into(), "1MiB", false) else {
        return;
    };
    let mut command = fixture.default_log_run();
    let mut growth = fixture.default_log_run();
    growth.args([
        "--",
        "/usr/bin/python3",
        "-I",
        "-S",
        "-c",
        "import os\nfor i in range(8):\n try: os.setpgid(0, i)\n except PermissionError: pass",
    ]);
    command.args(["--", "/bin/true"]);
    let root = fixture.root.join("state/hypershell/logs");
    let seed = command.output().unwrap();
    code(&seed, 0);
    let sample = fs::read_dir(&root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("hypershell_log.jsonl");
    let mut check = fixture.command("check");
    check
        .arg("--workspace")
        .arg(fixture.root.join("work"))
        .arg("--profile")
        .arg(&fixture.profile);
    let verify = |command: &mut Command, is_check: bool, denials: usize| {
        let child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let prefix = format!("run-{}-", child.id());
        let result = child.wait_with_output().unwrap();
        code(&result, 0);
        assert!(result.stderr.is_empty(), "{result:?}");
        let run = fs::read_dir(&root)
            .unwrap()
            .map(Result::unwrap)
            .find(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .unwrap();
        let bytes = fs::read(run.path().join("hypershell_log.jsonl")).unwrap();
        let events = parse(&bytes);
        if is_check {
            envelope(&events, "policy_check");
            assert_eq!(events.len(), 2);
            named(&events, "ProbeResult");
            named(&events, "PolicyApplied");
        } else {
            launch_evidence(&events);
            assert_eq!(events.len(), 4 + denials);
            if denials > 0 {
                assert!(bytes.len() > 16 * 1024);
                assert_eq!(
                    events
                        .iter()
                        .filter(|e| e["event"] == "SyscallDenied")
                        .count(),
                    denials
                );
            }
            assert_eq!(named(&events, "SandboxExited")["exit_code"], 0);
        }
    };
    // 6144 closed logs exhaust the live 16 KiB estimate, but 14 KiB
    // apiece occupies only 84 MiB. Use a real JSONL event with padding.
    let mut record = fs::read(&sample).unwrap();
    record.truncate(record.iter().position(|&b| b == b'\n').unwrap());
    assert!(record.len() < 14 * 1024);
    record.resize(14 * 1024 - 1, b' ');
    record.push(b'\n');
    let mut previous = 0;
    for count in [1500, 4000, 6144, 6950] {
        for i in previous..count {
            let dir = root.join(format!("run-19000-{i}"));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let path = dir.join("hypershell_log.jsonl");
            fs::write(&path, &record).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        previous = count;
        if count == 4000 && probe().listener_ok {
            verify(&mut growth, false, 8);
        }
        verify(&mut command, false, 0);
        verify(&mut check, true, 0);
        verify(&mut command, false, 0);
        assert!(sample.exists());
    }
}

#[test]
fn release_audit_locks_before_replaying_captured_output() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new_in("/tmp".into());
    let mut child = ManagedChild(
        fixture
            .default_log_run()
            .args([
                "--",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                "print('x'*524288)",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = child.0.stdout.take().unwrap();
    let mut poll = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll points to one live descriptor owned by stdout.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 5000) }, 1);
    assert_ne!(poll.revents & libc::POLLIN, 0);
    let run = fs::read_dir(fixture.root.join("state/hypershell/logs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let file = fs::File::open(run.path().join("hypershell_log.jsonl")).unwrap();
    // SAFETY: file is live. A slow consumer must not pin the completed log.
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        std::io::copy(&mut stdout, &mut std::io::sink()).unwrap(),
        524289
    );
    assert!(child.0.wait().unwrap().success());
}

#[test]
fn group_writable_state_reports_unified_fallback() {
    let Some(fixture) = Fixture::external_in("/tmp".into(), "1MiB", true) else {
        return;
    };
    let state = fixture.root.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o775)).unwrap();
    // Capture both streams of audit records without depending on pipe capacity.
    let stderr = fixture.root.join("stderr");
    let output = fixture
        .default_log_run()
        .args(["--", "/usr/bin/python3", "-I", "-S", "-c", HANDLED_DENIAL])
        .stderr(fs::File::create(&stderr).unwrap())
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, format!("{}\n", libc::EPERM).as_bytes());
    assert!(!state.join("hypershell").exists());
    let text = fs::read_to_string(stderr).unwrap();
    let records: Vec<Value> = text
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    launch_evidence(&records);
    assert_eq!(
        named(&records, "SyscallDenied")["data"]["syscall"],
        "setpgid"
    );
    let summary = format!(
        "hypershell: audit fallback records={} undelivered=0",
        records.len()
    );
    assert_eq!(
        text.lines().filter(|line| *line == summary).count(),
        1,
        "{text}"
    );
}

#[test]
fn unsafe_default_directory_falls_back_without_leaking_credentials() {
    let Some(fixture) = Fixture::external("1MiB", false) else {
        return;
    };
    let work = fixture.root.join("token=fixture-secret");
    fs::create_dir(&work).unwrap();
    for state in [Some(work.join("state")), None] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        cmd.env_remove("HOME").env_remove("XDG_STATE_HOME");
        if let Some(path) = state {
            cmd.env("XDG_STATE_HOME", path);
        }
        let out = cmd
            .arg("run")
            .arg("--workspace")
            .arg(&work)
            .arg("--profile")
            .arg(&fixture.profile)
            .args(["--", "/bin/sh", "-c", "printf ok"])
            .output()
            .unwrap();
        code(&out, 0);
        assert_eq!(out.stdout, b"ok");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("SandboxExited"), "{err}");
        assert!(err.contains("token=***"), "{err}");
        assert!(!err.contains("fixture-secret"));
        assert!(!work.join("state").exists());
    }
}

#[test]
fn disabled_never_opens_destination() {
    let Some(fixture) = Fixture::external("1MiB", false) else {
        return;
    };
    let profile = fs::read_to_string(&fixture.profile)
        .unwrap()
        .replace("enabled = true", "enabled = false");
    fs::write(&fixture.profile, profile).unwrap();
    symlink("/dev/null", &fixture.audit).unwrap();
    let result = fixture.shell("printf ok").output().unwrap();
    code(&result, 0);
    assert_eq!(result.stdout, b"ok");
    assert!(fixture.audit.is_symlink());
    assert!(!fixture.root.join("state").exists());
}

#[test]
fn probe_identifies_the_supervisor_without_environment_overrides() {
    let fixture = Fixture::new();
    let output = fixture
        .command("check")
        .env("POD_UID", "fake-uid")
        .env("POD_NAME", "fake-name")
        .env("POD_NAMESPACE", "fake-namespace")
        .env("HOSTNAME", "spoofed-from-env")
        .args(["--probe-only", "--json", "--audit-log"])
        .arg(&fixture.audit)
        .output()
        .unwrap();
    code(&output, 0);
    let events = fixture.events();
    let row = named(&events, "ProbeResult");
    let kernel = |file: &str| fs::read_to_string(format!("/proc/sys/kernel/{file}")).unwrap();
    assert_eq!(row["hostname"], kernel("hostname").trim_end());
    for key in ["pod_uid", "pod_name", "pod_namespace", "pod_id"] {
        assert!(row.get(key).is_none());
    }
    let system = &row["system"];
    assert_eq!(system["os"], "linux");
    assert_eq!(system["kernel_release"], kernel("osrelease").trim_end());
    assert_eq!(system["architecture"], std::env::consts::ARCH);
    assert_eq!(system["hypershell_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        system["git_revision"].as_str(),
        option_env!("HYPERSHELL_GIT_REV")
    );
}

#[test]
fn probe_only_emits_no_policy_or_workload_evidence() {
    let fixture = Fixture::new();
    let default = fixture
        .command("check")
        .args(["--probe-only", "--json"])
        .output()
        .unwrap();
    code(&default, 0);
    assert!(default.stderr.is_empty(), "{default:?}");
    let report: Value = serde_json::from_slice(&default.stdout).unwrap();
    assert_eq!(report["scope"], "probe_only");
    assert!(!fixture.audit.exists());
    fixture.cleaned();

    let output = fixture
        .command("check")
        .args(["--probe-only", "--json", "--audit-log"])
        .arg(&fixture.audit)
        .output()
        .unwrap();
    code(&output, 0);
    let events = fixture.events();
    envelope(&events, "probe_only");
    named(&events, "ProbeResult");
    assert_eq!(events.len(), 1);
    assert!(output.stderr.is_empty());
    assert!(serde_json::from_slice::<Value>(&output.stdout)
        .unwrap()
        .is_object());
}

#[test]
fn check_records_compilation_without_claiming_enforcement_or_execution() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let scratch = fixture.root.join("check-job");
    let output = fixture
        .command("check")
        .arg("--workspace")
        .arg(&fixture.root)
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--audit-log")
        .arg(&fixture.audit)
        .arg("--json")
        .output()
        .unwrap();
    code(&output, 0);
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(report["workload_executed"], false);
    let events = fixture.events();
    envelope(&events, "policy_check");
    let policy = named(&events, "PolicyApplied");
    assert_eq!(policy["enforcement_installed"], false);
    assert_eq!(policy["workload_executed"], false);
    absent(&events, "SandboxStarted");
    absent(&events, "SandboxExited");
    assert!(!scratch.exists());
}

#[test]
fn check_preparation_failure_still_audits_the_logical_snapshot() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let profile = fs::read_to_string(&fixture.profile).unwrap();
    fs::write(
        &fixture.profile,
        profile.replace("preset = \"code-execution\"", "preset = \"strict\""),
    )
    .unwrap();
    let output = fixture
        .command("check")
        .arg("--workspace")
        .arg(&fixture.root)
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--audit-log")
        .arg(&fixture.audit)
        .arg("--json")
        .output()
        .unwrap();
    code(&output, 126);
    let events = fixture.events();
    envelope(&events, "policy_check");
    let policy = named(&events, "PolicyApplied");
    assert_eq!(policy["enforcement_installed"], false);
    assert_eq!(policy["workload_executed"], false);
    absent(&events, "SandboxStarted");
    absent(&events, "SandboxExited");
    absent(&events, "DegradeUsed");
    fixture.cleaned();
}

#[test]
fn unavailable_executable_is_never_audited_as_started() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .run()
        .args(["--", "/hypershell-absent-executable"])
        .output()
        .unwrap();
    code(&output, 127);
    let events = fixture.events();
    envelope(&events, "run");
    named(&events, "PolicyApplied");
    absent(&events, "SandboxStarted");
    assert_eq!(named(&events, "SandboxExited")["exit_code"], 127);
    fixture.cleaned();
}

#[test]
fn timeout_and_output_budget_emit_real_resource_limit_evidence() {
    let Some(_) = kernel() else { return };
    for (timeout, output_limit, script, expected, resource) in [
        (80, 1048576, "exec /bin/sleep 30", 124, "timeout"),
        (
            5000,
            32,
            "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done",
            125,
            "output",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.profile(timeout, output_limit);
        let output = fixture.shell(script).output().unwrap();
        code(&output, expected);
        let events = fixture.events();
        launch_evidence(&events);
        let limit = named(&events, "ResourceLimit");
        assert_eq!(limit["resource"], resource);
        assert_eq!(limit["job_id"], named(&events, "SandboxStarted")["job_id"]);
        assert!(limit["sequence"].as_u64() < named(&events, "SandboxExited")["sequence"].as_u64());
        fixture.cleaned();
    }
}

#[test]
fn disabled_stream_limits_do_not_override_audit_output_budget() {
    for (stderr_max, script, expected_limit) in [
        ("0B", "printf '%2500s' x; printf '%2500s' x >&2", Some(4096)),
        ("1KiB", "printf '%1500s' x >&2", Some(1024)),
        ("0B", "printf 'out'; printf 'err' >&2", None),
    ] {
        let Some(fixture) = Fixture::external(stderr_max, false) else {
            return;
        };
        fixture.limits.set((5000, 4096));
        let output = fixture.shell(script).output().unwrap();
        let events = fixture.events();
        launch_evidence(&events);
        if let Some(expected_limit) = expected_limit {
            code(&output, 125);
            let limit = named(&events, "ResourceLimit");
            assert_eq!(limit["resource"], "output");
            assert_eq!(limit["limit"], expected_limit);
            let started = named(&events, "SandboxStarted");
            assert_eq!(limit["job_id"], started["job_id"]);
            assert!(started["sequence"].as_u64() < limit["sequence"].as_u64());
            assert!(
                limit["sequence"].as_u64() < named(&events, "SandboxExited")["sequence"].as_u64()
            );
        } else {
            code(&output, 0);
            assert_eq!(output.stdout, b"out");
            assert_eq!(output.stderr, b"err");
            absent(&events, "ResourceLimit");
        }
        fixture.cleaned();
    }
}

#[test]
fn audit_options_require_a_unique_nonempty_value_in_supported_commands() {
    let fixture = Fixture::new();
    for args in [
        vec!["run", "--audit-log"],
        vec!["run", "--audit-log", "", "--", "/bin/true"],
        vec![
            "run",
            "--audit-log",
            "a",
            "--audit-log",
            "b",
            "--",
            "/bin/true",
        ],
        vec!["check", "--audit-log"],
        vec!["check", "--audit-log", ""],
        vec!["check", "--audit-log", "a", "--audit-log", "b"],
        vec!["check", "--probe-only", "--audit-log", ""],
        vec!["profile", "list", "--audit-log", "a"],
        vec!["serve", "--stdio", "--audit-log", "a"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_hypershell"))
            .current_dir(&fixture.root)
            .args(&args)
            .output()
            .unwrap();
        code(&output, 2);
        assert!(output.stdout.is_empty(), "arguments={args:?}");
    }
    assert!(!fixture.root.join("a").exists());
    assert!(!fixture.root.join("b").exists());
}

#[test]
fn audit_flags_after_separator_are_literal_workload_arguments() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .shell("printf '%s\\n' \"$@\"")
        .args(["payload", "--audit-log", "untouched"])
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"--audit-log\nuntouched\n");
    launch_evidence(&fixture.events());
    assert!(!fixture.root.join("untouched").exists());
    fixture.cleaned();
}

#[test]
fn unsafe_target_is_never_opened() {
    let Some(fixture) = Fixture::external("1MiB", false) else {
        return;
    };
    let target = fixture.root.join("valuable");
    fs::write(&target, b"preserve").unwrap();
    let linked = fixture.root.join("linked");
    symlink(&target, &linked).unwrap();
    let fifo = fixture.root.join("fifo");
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    for audit in [
        linked,
        fifo,
        fixture.root.clone(),
        PathBuf::from("/dev/full"),
    ] {
        let scratch = fixture.root.join("refused-job");
        let mut command = fixture.command("run");
        command
            .arg("--profile")
            .arg(&fixture.profile)
            .arg("--audit-log")
            .arg(&audit)
            .args(["--", "/bin/sh", "-c", "printf executed > marker"]);
        let output = bounded_output(command);
        code(&output, 125);
        assert!(output.stdout.is_empty());
        assert!(!scratch.exists());
        fixture.cleaned();
    }
    let output = fixture
        .command("run")
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--audit-log")
        .arg(&target)
        .args(["--", "/bin/echo", "must-not-execute"])
        .stdout(fs::OpenOptions::new().append(true).open(&target).unwrap())
        .output()
        .unwrap();
    code(&output, 125);
    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn audit_io_failure_preserves_exit() {
    let Some(fixture) = Fixture::external("1MiB", false) else {
        return;
    };
    // A regular audit file opens successfully but the first write returns
    // EFBIG without filling the filesystem.
    let mut command = fixture.shell("printf executed; exit 7");
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = bounded_output(command);
    code(&output, 7);
    assert_eq!(output.stdout, b"executed");
    assert_eq!(fs::metadata(&fixture.audit).unwrap().len(), 0);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr.matches("WARNING").count(), 1, "{stderr}");
    assert!(stderr.contains("SandboxExited"), "{stderr}");
    fixture.cleaned();
}

fn bounded_output(mut command: Command) -> Output {
    let mut child = ManagedChild(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.0.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "audit path must never block opening or writing"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    use std::io::Read;
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    Output {
        status: child.0.wait().unwrap(),
        stdout,
        stderr,
    }
}

struct ManagedChild(Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(6);
            while self.0.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.0.try_wait().unwrap().is_none() {
                let _ = self.0.kill();
            }
        }
        let _ = self.0.wait();
    }
}

#[test]
fn forwarded_termination_signals_leave_a_terminal_audit_and_no_descendants() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        let scratch = fixture.root.join("signal-job");
        let mut command = fixture.run();
        command.args(["--", "/bin/sh", "-c", "trap '' INT TERM; /bin/sleep 30 & child=$!; printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait"]);
        let mut child = ManagedChild(
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join("ready")) {
                let pids: Vec<u32> = text.lines().filter_map(|line| line.parse().ok()).collect();
                if pids.len() == 2 {
                    break;
                }
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "CLI exited before readiness"
            );
            assert!(
                Instant::now() < deadline,
                "audit signal payload did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let cli_pid = child.0.id();
        assert_eq!(unsafe { libc::kill(cli_pid as i32, signal) }, 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "CLI did not reap signaled workload"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(128 + signal));
        let events = fixture.events();
        launch_evidence(&events);
        absent(&events, "ResourceLimit");
        assert!(!scratch.exists());
        no_cgroup(probe, cli_pid);
        fixture.cleaned();
    }
}

#[test]
fn sigterm_reaps_the_workload_without_an_audit_log() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let policy = fs::read_to_string(&fixture.profile)
        .unwrap()
        .replace("enabled = true", "enabled = false");
    fs::write(&fixture.profile, policy).unwrap();
    let mut command = fixture.command("run");
    command.arg("--profile").arg(&fixture.profile).args(["--", "/bin/sh", "-c", "trap '' INT TERM; /bin/sleep 30 & child=$!; printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait"]);
    let mut child = ManagedChild(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(fixture.root.join("ready")) {
            if text.lines().filter(|line| !line.is_empty()).count() == 2 {
                break;
            }
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "CLI exited before workload readiness"
        );
        assert!(Instant::now() < deadline, "workload did not run");
        std::thread::sleep(Duration::from_millis(5));
    }
    let cli_pid = child.0.id();
    assert_eq!(unsafe { libc::kill(cli_pid as i32, libc::SIGTERM) }, 0);
    let deadline = Instant::now() + Duration::from_secs(7);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "CLI did not finish after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(143));
    no_cgroup(probe, cli_pid);
    assert!(!fixture.audit.exists());
    fixture.cleaned();
}

#[test]
fn check_signals_interrupt_a_full_stdout_pipe_without_changing_shared_flags() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        let scratch = fixture.root.join("blocked-check-output");
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let _read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let flags = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let filler = [b'P'; 4096];
        for length in [4096, 512, 64, 1] {
            loop {
                let count =
                    unsafe { libc::write(write.as_raw_fd(), filler.as_ptr().cast(), length) };
                if count < 0 {
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EAGAIN)
                    );
                    break;
                }
                assert!(count > 0);
            }
        }
        // This test owns the pipe's OFD. Restore its original blocking mode
        // before inheritance and retain a dup to detect accidental flag edits.
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, flags) },
            0
        );
        let mut command = fixture.command("check");
        command.arg("--workspace").arg(&fixture.root);
        command
            .arg("--profile")
            .arg(&fixture.profile)
            .arg("--audit-log")
            .arg(&fixture.audit)
            .arg("--json");
        let mut child = ManagedChild(
            command
                .stdout(Stdio::from(write.try_clone().unwrap()))
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let cli_pid = child.0.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if fs::read_to_string(&fixture.audit)
                .is_ok_and(|text| text.contains("\"event\":\"PolicyApplied\""))
            {
                assert!(
                    !scratch.exists(),
                    "check must discard prepared resources before output"
                );
                break;
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "check exited before its audit evidence"
            );
            assert!(
                Instant::now() < deadline,
                "check did not finish preparation"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(unsafe { libc::kill(cli_pid as i32, signal) }, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "check did not interrupt its blocked stdout"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(128 + signal));
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) },
            flags
        );
        let events = fixture.events();
        envelope(&events, "policy_check");
        absent(&events, "SandboxStarted");
        absent(&events, "SandboxExited");
        assert!(!scratch.exists());
        no_cgroup(probe, cli_pid);
        fixture.cleaned();
    }
}

fn no_cgroup(probe: &ProbeReport, cli_pid: u32) {
    if let Some(delegated) = probe.cgroup_delegated_path.as_deref() {
        let prefix = format!("hypershell.{cli_pid}.");
        assert!(
            !fs::read_dir(delegated).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&prefix)),
            "owned cgroup leaked"
        );
    }
}
