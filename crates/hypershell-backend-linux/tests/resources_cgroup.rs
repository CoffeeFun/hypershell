#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities::{self, ProbeReport},
    enforcement::{LaunchControl, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
};
use hypershell_core::policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration};
use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "hypershell-resource-cgroup-test-{}-{epoch}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn delegated_cgroup_limits_are_exact_and_bound_the_running_task() {
    let Some((uid, probe)) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let code = r#"import errno, os
try:
    pid = os.fork()
except OSError as error:
    assert error.errno == errno.EAGAIN, error
else:
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
    raise AssertionError('pids.max allowed an extra process')
"#;
    let plan = prepare_plan(
        &fixture,
        false,
        uid,
        &probe,
        &[
            ("memory_max", "\"96MiB\""),
            ("swap_max", "\"8MiB\""),
            ("cpu_max", "\"100%\""),
            // The host-side anchor, PID 1, and the workload fill this limit.
            ("pids_max", "3"),
        ],
        code,
        Default::default(),
    );
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    let report = plan.enforcement_report().unwrap();
    assert!(report.resource_limits_enforced);
    assert_eq!(report.cgroup_limits.memory_max, 96 * 1024 * 1024);
    assert_eq!(report.cgroup_limits.swap_max, 8 * 1024 * 1024);
    assert_eq!(report.cgroup_limits.pids_max, 3);
    // Exclude the first (aggregate) row from the online CPU count.
    let stat = fs::read_to_string("/proc/stat").unwrap();
    let cpu = 100.min(50 * stat.matches("\ncpu").count() as u64);
    assert_eq!(report.cgroup_limits.cpu_max, cpu);
    for (name, expected) in [
        ("memory.max", "100663296"),
        ("memory.swap.max", "8388608"),
        ("memory.oom.group", "0"),
        ("cpu.max", format!("{} 100000", cpu * 1000).as_str()),
        ("pids.max", "3"),
    ] {
        assert_eq!(
            fs::read_to_string(cgroup.join(name)).unwrap().trim(),
            expected,
            "{name}"
        );
    }
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(5)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(
        outcome.reason,
        LaunchReason::Exited { code: 0 },
        "stderr: {}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    assert!(outcome.cgroup_stats.unwrap().pids_max > 0);
    assert!(!cgroup.exists());
}

#[test]
fn delegated_memory_limit_kills_job_and_records_oom() {
    let Some((uid, probe)) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let code = r#"data = bytearray(64 * 1024 * 1024)
for offset in range(0, len(data), 4096):
    data[offset] = 1
print('allocation unexpectedly finished')
"#;
    let plan = prepare_plan(
        &fixture,
        false,
        uid,
        &probe,
        &[("memory_max", "\"32MiB\"")],
        code,
        Default::default(),
    );
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(10)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(outcome.reason, LaunchReason::Oom, "{outcome:?}");
    assert_eq!(outcome.exit_code, 137);
    assert!(outcome.stdout.is_empty());
    let events = outcome.cgroup_stats.unwrap();
    assert!(events.memory_oom > 0 && events.memory_oom_kill > 0);
    assert!(!cgroup.exists());
}

fn delegated_probe() -> Option<(u32, ProbeReport)> {
    let uid = unsafe { libc::geteuid() };
    let probe = capabilities::probe().unwrap();
    if uid == 0 || !probe.namespace_ok || !probe.cgroup_writable || !probe.namespaces.pid {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "non-root namespace/cgroup runner required: {probe:?}"
        );
        eprintln!("SKIP reason=ordinary-user namespace/cgroup runner unavailable");
        return None;
    }
    Some((uid, probe))
}

fn prepare_plan(
    fixture: &Fixture,
    separate: bool,
    uid: u32,
    probe: &ProbeReport,
    resource_fields: &[(&str, &str)],
    code: &str,
    resources: hypershell_core::execution::JobResourceLimits,
) -> LaunchPlan {
    let workspace = fixture.0.join("workspace");
    fs::create_dir(&workspace).unwrap();
    let mut in_resources = false;
    let source = include_str!("../../../profiles/default.toml")
        .lines()
        .map(|line| {
            if line.starts_with('[') {
                in_resources = line == "[resources]";
            }
            if in_resources {
                if let Some((field, _)) = line.split_once(" = ") {
                    if let Some((_, value)) =
                        resource_fields.iter().find(|(name, _)| *name == field)
                    {
                        return format!("{field} = {value}");
                    }
                }
            }
            line.to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let source = if separate {
        source
            .replace("process_view = \"private\"", "process_view = \"inherit\"")
            .replace(
                "allow_from_default = []",
                "allow_from_default = ['setsid','setpgid']",
            )
    } else {
        source
    };
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "cgroup-resources-test",
            &declaration,
            &CompileContext {
                workspace,
                job_scratch: fixture.0.clone(),
                agent_root: PathBuf::new(),
                uid,
            },
            1,
            &JobRestrictions::default(),
        )
        .unwrap();
    let mut spec = LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]);
    spec.resources = resources;
    LaunchPlan::prepare(Arc::new(snapshot), spec)
        .and_then(|plan| plan.compile_enforcement(probe))
        .unwrap()
}

#[test]
fn per_job_oom_and_pid_recovery() {
    let Some((uid, probe)) = delegated_probe() else {
        return;
    };
    for children in [1, 2] {
        let fixture = Fixture::new();
        let code = format!(
            r#"import os, errno, signal
pids = []
start, release = os.pipe()
ready, notify = os.pipe()
hold, wake = os.pipe()
for index in range({children}):
    pid = os.fork()
    if not pid:
        os.read(start, 1)
        # Both children fit alone. Keep the first allocation live while
        # the second commits, so only their combined use exceeds 48 MiB.
        if index == 1:
            assert os.read(ready, 1) == b'1'
        data = bytearray((96 if {children} == 1 else 32) * 1024 * 1024)
        if index == 0:
            os.write(notify, b'1')
            os.read(hold, 1)
        os._exit(0)
    pids.append(pid)
try:
    if os.fork()==0: os._exit(1)
except OSError as e:
    assert e.errno==errno.EAGAIN
else:
    raise AssertionError('unexpected process slot')
os.write(release, b'x' * len(pids))
# Wait for the last child before releasing the first child's allocation.
statuses = [os.waitpid(pids.pop(), 0)[1]]
os.close(release)
if pids:
    os.write(wake, b'x')
    statuses.append(os.waitpid(pids.pop(), 0)[1])
# The kernel may kill multiple children before memory is reclaimed.
exit_codes = [os.waitstatus_to_exitcode(status) for status in statuses]
assert -signal.SIGKILL in exit_codes, exit_codes
assert all(code in (0, -signal.SIGKILL) for code in exit_codes), exit_codes

# The parent must be able to reuse a slot that was unavailable before OOM.
pid = os.fork()
if not pid:
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
print('recovered')
"#
        );
        let plan = prepare_plan(
            &fixture,
            false,
            uid,
            &probe,
            &[("swap_max", "\"0B\"")],
            &code,
            hypershell_core::execution::JobResourceLimits {
                max_memory_bytes: Some((48 << 20) + 1),
                max_processes: Some(3 + children),
                max_cpu_percent: None,
            },
        );
        assert_eq!(
            fs::read_to_string(plan.cgroup_path().unwrap().join("memory.max"))
                .unwrap()
                .trim(),
            (48 << 20).to_string()
        );
        let result = Launcher::new()
            .unwrap()
            .execute_controlled(
                plan,
                Arc::new(LaunchControl::new(Some(Duration::from_secs(15)), None)),
            )
            .unwrap();
        assert_eq!(
            result.reason,
            LaunchReason::Exited { code: 0 },
            "{result:?}"
        );
        assert_eq!(result.stdout, b"recovered\n");
        assert!(result.cgroup_stats.unwrap().memory_oom_kill > 0);
    }
}

#[test]
fn delegated_cgroup_reaps_adopted_children_outside_the_original_group() {
    let Some((uid, probe)) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let code = r#"import os, time
for name in ("setsid", "setpgid"):
    if os.fork() == 0:
        if name == "setsid":
            os.setsid()
        else:
            os.setpgid(0,0)
        with open(name,'w') as f:
            f.write(str(os.getpid()))
        time.sleep(30)
        os._exit(0)
    while not os.path.exists(name) or not os.stat(name).st_size: time.sleep(.01)
"#;
    let plan = prepare_plan(&fixture, true, uid, &probe, &[], code, Default::default());
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(
            plan,
            Arc::new(LaunchControl::new(Some(Duration::from_secs(5)), None)),
        )
        .unwrap();
    assert_eq!(
        outcome.reason,
        LaunchReason::Exited { code: 0 },
        "{}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    for name in ["setsid", "setpgid"] {
        let pid = fs::read_to_string(fixture.0.join("workspace").join(name))
            .unwrap()
            .parse::<u32>()
            .unwrap();
        assert!(
            !PathBuf::from(format!("/proc/{pid}")).exists(),
            "unreaped {name} child {pid}"
        );
    }
}
