#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities::{self, NetMode, ProbeReport},
    enforcement::{
        LaunchControl, LaunchError, LaunchPlan, LaunchReason, LaunchSpec, Launcher, Stage,
    },
};
use hypershell_core::policy::{
    CompileContext, JobFilesystemRestrictions, JobRestrictions, PolicyCompiler, PolicyDeclaration,
    PolicySnapshot,
};
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DEFAULT_PROFILE: &str = include_str!("../../../profiles/default.toml");

struct Fixture {
    workspace: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let timer = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "hypershell-linux-v1-test-{}-{timer}",
            std::process::id(),
        ));
        fs::create_dir(&root).unwrap();
        let workspace = root.join("work");
        fs::create_dir(&workspace).unwrap();
        Self { workspace, root }
    }

    fn source(&self, deny: &[&str], extra_reads: &[&Path]) -> String {
        let extra_reads = std::iter::once("${WORKSPACE}/readonly")
            .chain(extra_reads.iter().map(|path| path.to_str().unwrap()))
            .map(|path| format!("{path:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut in_filesystem = false;
        DEFAULT_PROFILE
            .lines()
            .map(|line| {
                if line.starts_with('[') {
                    in_filesystem = line == "[filesystem]";
                }
                if !in_filesystem {
                    return line.to_owned();
                }
                if let Some(readonly) = line.strip_prefix("read_only = [") {
                    format!("read_only = [{extra_reads}, {readonly}")
                } else if line.starts_with("deny = ") {
                    format!("deny = {deny:?}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn snapshot(
        &self,
        deny: &[&str],
    ) -> Result<Arc<PolicySnapshot>, hypershell_core::policy::PolicyError> {
        self.snapshot_with_reads(deny, &[])
    }

    fn snapshot_with_reads(
        &self,
        deny: &[&str],
        reads: &[&Path],
    ) -> Result<Arc<PolicySnapshot>, hypershell_core::policy::PolicyError> {
        self.snapshot_from_source(&self.source(deny, reads))
    }

    fn snapshot_from_source(
        &self,
        source: &str,
    ) -> Result<Arc<PolicySnapshot>, hypershell_core::policy::PolicyError> {
        self.snapshot_for_job(source, &JobRestrictions::default())
    }

    fn snapshot_for_job(
        &self,
        source: &str,
        job: &JobRestrictions,
    ) -> Result<Arc<PolicySnapshot>, hypershell_core::policy::PolicyError> {
        let declaration = PolicyDeclaration::parse(source)?;
        let context = CompileContext {
            workspace: self.workspace.clone(),
            job_scratch: self.root.clone(),
            agent_root: PathBuf::new(),
            uid: unsafe { libc::geteuid() },
        };
        PolicyCompiler::new(None)
            .prepare("test-policy", &declaration, &context, 1, job)
            .map(Arc::new)
    }

    fn work(&self, name: &str) -> PathBuf {
        self.workspace.join(name)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn mutable_nested_deny_blocks_only_the_selected_subtree() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::create_dir_all(fixture.work("project/.ssh/inner")).unwrap();
    fs::create_dir(fixture.work("project/.ssh-old")).unwrap();
    fs::write(fixture.work("project/.ssh/config"), b"fixture").unwrap();
    fs::write(fixture.work("project/.ssh-old/config"), b"sibling").unwrap();
    fs::hard_link(
        fixture.work("project/.ssh/config"),
        fixture.work("hardlink"),
    )
    .unwrap();
    fs::copy(fixture.work("project/.ssh/config"), fixture.work("copy")).unwrap();
    std::os::unix::fs::symlink("project/.ssh", fixture.work("selected")).unwrap();
    std::os::unix::fs::symlink("project/.ssh/config", fixture.work("blocked_link")).unwrap();
    std::os::unix::fs::symlink("copy", fixture.work("allowed_link")).unwrap();
    let snapshot = fixture
        .snapshot(&["${WORKSPACE}/selected", "${WORKSPACE}/project/.ssh/inner"])
        .unwrap();

    let code = r#"
from pathlib import Path
import errno
import os
for name in ('project/.ssh/config', 'selected/config', 'blocked_link'):
    try:
        Path(name).read_bytes()
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.ENOENT), error
    else:
        raise AssertionError(name)
assert Path('project/.ssh-old/config').read_bytes() == b'sibling'
for name in ('hardlink', 'copy', 'allowed_link'):
    assert Path(name).read_bytes() == b'fixture', name
try:
    os.rename('project', 'moved')
except OSError as error:
    assert error.errno == errno.EBUSY, error
else:
    raise AssertionError('writable ancestor moved within the task')
Path('ordinary').write_bytes(b'present')
os.rename('ordinary', 'output')
"#;
    let plan = LaunchPlan::prepare(
        snapshot,
        LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let evidence = &plan.enforcement_report().unwrap().filesystem_deny;
    assert_eq!(
        evidence["masked"],
        serde_json::json!([fixture.work("project/.ssh")])
    );
    assert_eq!(evidence["warnings"], serde_json::json!([]));
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(4)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(fixture.work("output")).unwrap(), b"present");
    assert_eq!(
        fs::read(fixture.work("project/.ssh/config")).unwrap(),
        b"fixture"
    );
}

#[test]
fn added_write_grant_keeps_nested_profile_readonly_carveouts() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let extra = fixture.root.join("extra");
    fs::create_dir_all(extra.join(".git")).unwrap();
    fs::write(extra.join(".git/HEAD"), b"ref").unwrap();
    // The profile keeps extra/.git read-only; the job then adds extra writable.
    let git = extra.join(".git");
    let declaration = PolicyDeclaration::parse(&fixture.source(&[], &[&git])).unwrap();
    let context = CompileContext {
        workspace: fixture.workspace.clone(),
        job_scratch: fixture.root.clone(),
        agent_root: PathBuf::new(),
        uid: unsafe { libc::geteuid() },
    };
    let compiler = PolicyCompiler::new(None);
    let code = r#"
from pathlib import Path
import errno
import sys
extra, expanded = Path(sys.argv[1]), sys.argv[2] == "1"
try:
    (extra / 'out').write_bytes(b'written')
except OSError as error:
    assert not expanded and error.errno in (errno.EACCES, errno.ENOENT, errno.EROFS), error
else:
    assert expanded, 'baseline wrote outside its grants'
if expanded:
    assert (extra / '.git/HEAD').read_bytes() == b'ref'
    for name in ('.git/HEAD', '.git/new'):
        try:
            (extra / name).write_bytes(b'tampered')
        except OSError as error:
            assert error.errno in (errno.EROFS, errno.EACCES), error
        else:
            raise AssertionError(name)
"#;
    for expanded in [false, true] {
        let restrictions = JobRestrictions {
            filesystem: expanded.then(|| JobFilesystemRestrictions {
                add_read_write: vec![extra.display().to_string()],
                ..JobFilesystemRestrictions::default()
            }),
            ..JobRestrictions::default()
        };
        let snapshot = compiler
            .prepare("test-policy", &declaration, &context, 1, &restrictions)
            .map(Arc::new)
            .unwrap();
        assert_eq!(snapshot.expansion().is_some(), expanded);
        let argv = [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            code,
            extra.to_str().unwrap(),
            if expanded { "1" } else { "0" },
        ];
        let plan = LaunchPlan::prepare(snapshot, LaunchSpec::new(argv))
            .and_then(|plan| plan.compile_enforcement(&probe))
            .unwrap();
        let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(4)), None));
        let outcome = Launcher::new()
            .unwrap()
            .execute_controlled(plan, control)
            .unwrap();
        assert_eq!(outcome.exit_code, 0, "expanded={expanded} {outcome:?}");
    }
    assert_eq!(fs::read(extra.join("out")).unwrap(), b"written");
    assert_eq!(fs::read(extra.join(".git/HEAD")).unwrap(), b"ref");
    assert!(!extra.join(".git/new").exists());
}

#[test]
fn explicit_upgrade_of_a_narrowed_readonly_child_is_writable() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let extra = fixture.root.join("extra");
    let git = extra.join(".git");
    fs::create_dir_all(&git).unwrap();
    fs::write(git.join("HEAD"), b"ref").unwrap();
    let declaration = PolicyDeclaration::parse(&fixture.source(&[], &[&git])).unwrap();
    let context = CompileContext {
        workspace: fixture.workspace.clone(),
        job_scratch: fixture.root.clone(),
        agent_root: PathBuf::new(),
        uid: unsafe { libc::geteuid() },
    };
    // Narrowing drops extra/.git from the read-only grants; the job then adds
    // both extra and extra/.git writable.
    let restrictions = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            // Keep the default profile's runtime grants, including the
            // optional /lib64 that holds the x86_64 dynamic loader; listing
            // it keeps it optional where it does not exist.
            read_only: Some(
                ["/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"]
                    .map(String::from)
                    .to_vec(),
            ),
            add_read_write: vec![extra.display().to_string(), git.display().to_string()],
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let snapshot = PolicyCompiler::new(None)
        .prepare("test-policy", &declaration, &context, 1, &restrictions)
        .map(Arc::new)
        .unwrap();
    let argv = [
        "/usr/bin/python3",
        "-I",
        "-S",
        "-c",
        "import pathlib, sys; root = pathlib.Path(sys.argv[1]); \
         (root / 'out').write_bytes(b'written'); \
         (root / '.git/HEAD').write_bytes(b'updated')",
        extra.to_str().unwrap(),
    ];
    let plan = LaunchPlan::prepare(snapshot, LaunchSpec::new(argv))
        .and_then(|plan| plan.compile_enforcement(&probe))
        .unwrap();
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(4)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(extra.join("out")).unwrap(), b"written");
    assert_eq!(fs::read(git.join("HEAD")).unwrap(), b"updated");
}

#[test]
fn explicit_readonly_alias_preserves_target_writes_and_denies() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let target = fixture.work("project");
    let alias = fixture.root.join("project-view");
    let nested_target = fixture.root.join("nested-project");
    let nested_alias = fixture.root.join("nested-project-view");
    let nested_writable = nested_target.join("writable");
    let missing = fixture.root.join("not-present");
    fs::create_dir_all(target.join("private")).unwrap();
    fs::write(target.join("content"), b"original").unwrap();
    fs::write(target.join("private/secret"), b"hidden").unwrap();
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    std::os::unix::fs::symlink(target.join("content"), target.join("redirect")).unwrap();
    fs::create_dir_all(&nested_writable).unwrap();
    std::os::unix::fs::symlink(&nested_target, &nested_alias).unwrap();
    let source = fixture
        .source(
            &["${WORKSPACE}/project/private"],
            &[&alias, &nested_alias, &nested_target],
        )
        .replace(
            "read_write = [",
            &format!("read_write = [{nested_writable:?}, "),
        )
        .replace(
            "read_only_if_exists = [",
            &format!("read_only_if_exists = [{missing:?}, "),
        );
    let code = r#"
from pathlib import Path
import errno
import sys
view, target, nested_view, nested_target = map(Path, sys.argv[1:])
assert (view / 'content').read_bytes() == b'original'
for name, errors in [('content', (errno.EROFS,)), ('redirect', (errno.ELOOP, errno.EROFS))]:
    try:
        (view / name).write_bytes(b'denied')
    except OSError as error:
        assert error.errno in errors, error
    else:
        raise AssertionError(name)
for root in (view, target):
    try:
        (root / 'private/secret').read_bytes()
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.ENOENT), error
    else:
        raise AssertionError(root)
(target / 'content').write_bytes(b'updated')
assert (view / 'content').read_bytes() == b'updated'
(nested_target / 'writable/content').write_bytes(b'updated')
assert (nested_view / 'writable/content').read_bytes() == b'updated'
try:
    (nested_view / 'writable/content').write_bytes(b'denied')
except OSError as error:
    assert error.errno == errno.EROFS, error
else:
    raise AssertionError('nested write through readonly view')
assert not Path('/sbin').exists(), 'an undeclared top-level alias was installed'
"#;
    let plan = LaunchPlan::prepare(
        fixture.snapshot_from_source(&source).unwrap(),
        LaunchSpec::new([
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            code,
            alias.to_str().unwrap(),
            target.to_str().unwrap(),
            nested_alias.to_str().unwrap(),
            nested_target.to_str().unwrap(),
        ]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let report = plan.enforcement_report().unwrap();
    assert!(report.filesystem_aliases.iter().any(|entry| {
        entry.path == alias.display().to_string()
            && entry.target == target.display().to_string()
            && entry.presentation == "read_only_mount"
    }));
    assert!(report
        .filesystem_read_only_if_exists
        .skipped_missing
        .contains(&missing.display().to_string()));
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(4)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(target.join("content")).unwrap(), b"updated");
    assert!(fs::symlink_metadata(&alias).unwrap().is_symlink());
}

#[test]
fn missing_denies_only_warn_and_allow_a_later_entry() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::write(fixture.work("regular"), b"file").unwrap();
    std::os::unix::fs::symlink("absent", fixture.work("dangling")).unwrap();
    let snapshot = fixture
        .snapshot(&[
            "${WORKSPACE}/absent",
            "${WORKSPACE}/dangling",
            "${WORKSPACE}/regular/no-directory",
        ])
        .unwrap();
    let command = "mkdir absent && printf ok > absent/item && test \"$(cat dangling/item)\" = ok";
    let plan = LaunchPlan::prepare(snapshot, LaunchSpec::new(["/usr/bin/bash", "-c", command]))
        .and_then(|plan| plan.compile_enforcement(&probe))
        .unwrap();
    let evidence = &plan.enforcement_report().unwrap().filesystem_deny;
    assert_eq!(evidence["masked"], serde_json::json!([]));
    assert_eq!(
        evidence["ignored_missing"],
        serde_json::json!([
            fixture.work("absent"),
            fixture.work("dangling"),
            fixture.work("regular/no-directory"),
        ])
    );
    let warnings = evidence["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 3);
    assert!(warnings.iter().all(|warning| warning
        .as_str()
        .unwrap()
        .contains("ignored missing directory")));
    let outcome = Launcher::new().unwrap().execute(plan).unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(fixture.work("absent/item")).unwrap(), b"ok");
}

#[test]
fn replacing_a_prepared_deny_target_stops_launch() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::create_dir(fixture.work("private")).unwrap();
    let snapshot = fixture.snapshot(&["${WORKSPACE}/private"]).unwrap();
    let plan = LaunchPlan::prepare(
        snapshot,
        LaunchSpec::new(["/usr/bin/bash", "-c", ": > payload-executed"]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    fs::rename(fixture.work("private"), fixture.work("previous")).unwrap();
    fs::create_dir(fixture.work("private")).unwrap();
    let outcome = Launcher::new().unwrap().execute(plan).unwrap();
    assert!(
        matches!(
            outcome.reason,
            LaunchReason::SetupFailed {
                stage: Stage::Namespace,
                errno: libc::ESTALE,
            }
        ),
        "{outcome:?}"
    );
    assert!(!fixture.work("payload-executed").exists());
}

#[test]
fn deny_of_an_existing_file_is_unsupported_even_through_a_symlink() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::write(fixture.work("file"), b"fixture").unwrap();
    std::os::unix::fs::symlink("file", fixture.work("link")).unwrap();
    for deny in ["${WORKSPACE}/file", "${WORKSPACE}/link"] {
        let error = fixture.snapshot(&[deny]).unwrap_err();
        assert!(
            matches!(
                error,
                hypershell_core::policy::PolicyError::Unsupported(ref issue)
                    if issue.contains("directory targets only")
            ),
            "{error}"
        );
    }
}

#[test]
fn validates_all_path_entries_and_preserves_fixed_job_environment() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let snapshot = fixture.snapshot(&[]).unwrap();
    let mut launch = LaunchSpec::new(["true"]);
    launch.env.insert("PATH".into(), "/usr/bin:relative".into());
    let error = LaunchPlan::prepare(snapshot, launch).unwrap_err();
    assert!(error
        .to_string()
        .contains("conflicts with the fixed policy value"));

    let source = fixture.source(&[], &[]).replace(
        r#"PATH = "/usr/local/bin:/usr/bin:/bin""#,
        r#"PATH = "/usr/bin:relative""#,
    );
    let mut compiler = PolicyCompiler::new(None);
    let snapshot = compiler
        .compile_source(
            "invalid-path",
            &source,
            &CompileContext {
                workspace: fixture.workspace.clone(),
                job_scratch: fixture.root.clone(),
                agent_root: PathBuf::new(),
                uid: unsafe { libc::geteuid() },
            },
            None,
        )
        .unwrap();
    let error = LaunchPlan::prepare(Arc::new(snapshot), LaunchSpec::new(["true"])).unwrap_err();
    assert!(
        matches!(error, LaunchError::InvalidPlan(message) if message.contains("every task PATH entry"))
    );
}

fn report_skip(reason: &str) {
    // Keep environment skips visible even when libtest captures output.
    let test = thread::current();
    let _ = writeln!(
        std::io::stderr(),
        "SKIP reason={reason} test={}",
        test.name().unwrap_or("process_v1")
    );
}

fn delegated_probe() -> Option<ProbeReport> {
    let probe = capabilities::probe().unwrap();
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || !probe.namespace_ok || !probe.cgroup_writable || !probe.namespaces.pid {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "real non-root task lifecycle required, probe={probe:?}",
        );
        report_skip("Linux namespace/cgroup ordinary-user runner unavailable");
        return None;
    }
    Some(probe)
}

#[test]
fn omitted_network_policy_uses_the_host_network() {
    let Some(mut probe) = delegated_probe() else {
        return;
    };
    // Host networking must not depend on the ability to create a private
    // network namespace.
    probe.namespaces.network = false;
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let code = r#"
import socket
import sys

with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2) as client:
    client.sendall(b"from sandbox")
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
    pass
sender, receiver = socket.socketpair(type=socket.SOCK_DGRAM)
with sender, receiver:
    receiver.settimeout(2)
    assert sender.send(b"datagram") == 8
    assert receiver.recv(8) == b"datagram"
"#;
    let plan = LaunchPlan::prepare(
        fixture.snapshot(&[]).unwrap(),
        LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code, &port]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let report = plan.enforcement_report().unwrap();
    assert_eq!(report.network_mode, NetMode::Host);
    assert!(!report.namespace_views.network);

    let outcome = Launcher::new().unwrap().execute(plan).unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    let (mut client, _) = listener.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut message = Vec::new();
    client.read_to_end(&mut message).unwrap();
    assert_eq!(message, b"from sandbox");
}

#[test]
fn explicit_offline_network_policy_retains_socket_isolation() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    if !probe.namespaces.network {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "explicit offline policy requires a network namespace, probe={probe:?}",
        );
        eprintln!("SKIP reason=Linux network namespace unavailable");
        return;
    }
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let source = format!(
        "{}\n{}",
        fixture.source(&[], &[]),
        r#"
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true

[network.egress]
default = "deny"
allow = []

[network.tls]
mode = "passthrough"

[network.http]
rules = []
"#
    );
    let code = r#"
import errno
import socket

for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
    try:
        with socket.socket(family, socket.SOCK_STREAM):
            raise AssertionError(family)
    except PermissionError as error:
        assert error.errno == errno.EPERM
left, right = socket.socketpair()
with left, right:
    right.settimeout(2)
    left.sendall(b"stream")
    assert right.recv(6) == b"stream"
"#;
    let plan = LaunchPlan::prepare(
        fixture.snapshot_from_source(&source).unwrap(),
        LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let report = plan.enforcement_report().unwrap();
    assert_eq!(report.network_mode, NetMode::None);
    assert_eq!(report.network_ingress, "deny");
    assert!(report.namespace_views.network);

    let outcome = Launcher::new().unwrap().execute(plan).unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");

    // Ingress enables private IP sockets without granting a route to the host.
    use std::{io::Write, net::TcpStream};
    let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host_port = host.local_addr().unwrap().port().to_string();
    // Force a host-side collision and follow the actual published address.
    let port = host_port.clone();
    let source = source.replace("ingress_default = \"deny\"", "ingress_default = \"allow\"");
    fs::write(fixture.work("index.html"), "sandbox response").unwrap();
    let code = r#"
import http.server, socket, sys
with socket.socket() as sock:
    sock.settimeout(1)
    assert sock.connect_ex(("127.0.0.1", int(sys.argv[1]))) != 0
with http.server.HTTPServer(("127.0.0.1", int(sys.argv[2])), http.server.SimpleHTTPRequestHandler) as server:
    server.timeout = 6
    server.handle_request()
"#;
    let plan = LaunchPlan::prepare(
        fixture.snapshot_from_source(&source).unwrap(),
        LaunchSpec::new([
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            code,
            &host_port,
            &port,
        ]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let report = plan.enforcement_report().unwrap();
    assert_eq!(report.network_mode, NetMode::None);
    assert_eq!(report.network_ingress, "allow");
    let publications = plan.ingress_publications();
    let worker = thread::spawn(move || Launcher::new().unwrap().execute(plan).unwrap());
    let deadline = Instant::now() + Duration::from_secs(8);
    let address: std::net::SocketAddr = loop {
        if let Some(mapping) = publications().first() {
            assert_eq!(mapping["sandbox_port"], host.local_addr().unwrap().port());
            break serde_json::from_value(mapping["host_addr"].clone()).unwrap();
        }
        assert!(
            Instant::now() < deadline && !worker.is_finished(),
            "missing publication"
        );
        thread::sleep(Duration::from_millis(50));
    };
    let mut response = String::new();
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    client.read_to_string(&mut response).unwrap();
    let outcome = worker.join().unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert!(
        response.ends_with("sandbox response"),
        "{response:?} {outcome:?}"
    );
    assert!(TcpStream::connect(address).is_err());
}

#[test]
fn delegated_ordinary_user_exec_applies_filesystem_resources_and_lifecycle() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let uid = unsafe { libc::geteuid() };

    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::write(fixture.work("readonly/value"), b"original").unwrap();
    let script = fixture.work("task");
    fs::write(
        &script,
        br#"#!/usr/bin/bash
set -eu
[[ "$$" == 2 && "$PPID" == 1 && "$(umask)" == 0077 ]] || exit 51
[[ -e /proc/self/status && -d "$TMPDIR" ]] || exit 52
# /proc/self resolves per reader: the command substitution process, not the
# shell. Query the shell's own entry explicitly and require the pid file.
[[ -r /proc/$$/stat && "$(cut -d' ' -f1 /proc/$$/stat)" == "$$" ]] || exit 53
if printf x > /proc/sys/kernel/hostname 2>/dev/null; then exit 43; fi
[[ "$(cat readonly/value)" == original ]]
if printf replaced > readonly/value; then exit 42; fi
[[ ! -v TMP && ! -v TEMP ]]
printf '%s' "$PWD" > cwd-record
printf '%s' "$TMPDIR" > scratch-record
(sleep 60 &)
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o750)).unwrap();
    let plan = LaunchPlan::prepare(
        fixture.snapshot(&[]).unwrap(),
        LaunchSpec::new(["/usr/bin/bash", "./task"]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    assert!(plan.enforcement_report().unwrap().resource_limits_enforced);
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    // The aggregate CPU row comes first, only per-CPU rows follow a newline.
    let stat = fs::read_to_string("/proc/stat").unwrap();
    let single_cpu = stat.matches("\ncpu").count() == 1;
    for (name, expected) in [
        ("memory.max", "536870912"),
        ("memory.swap.max", "0"),
        ("memory.oom.group", "0"),
        ("pids.max", "32"),
        (
            "cpu.max",
            if single_cpu {
                "50000 100000"
            } else {
                "100000 100000"
            },
        ),
    ] {
        let value = fs::read_to_string(cgroup.join(name)).unwrap();
        assert_eq!(value.trim(), expected, "{name}");
    }
    let launcher = Launcher::new().unwrap();
    let result = launcher.execute(plan).unwrap();
    assert_eq!(
        result.reason,
        LaunchReason::Exited { code: 0 },
        "stderr={:?}",
        String::from_utf8_lossy(&result.stderr),
    );
    assert_eq!(
        fs::read(fixture.work("readonly/value")).unwrap(),
        b"original"
    );
    let cwd = fs::read_to_string(fixture.work("cwd-record")).unwrap();
    assert_eq!(Path::new(&cwd), fixture.workspace);
    let marker = fs::metadata(fixture.work("cwd-record")).unwrap();
    assert_eq!(marker.uid(), uid);
    assert_eq!(marker.mode() & 0o777, 0o600);
    let scratch = fs::read_to_string(fixture.work("scratch-record")).unwrap();
    assert!(!Path::new(&scratch).exists());
    assert!(!cgroup.exists());
}

#[test]
fn direct_script_reopens_the_pinned_file_at_its_original_path() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let programs = fixture.root.join("programs");
    fs::create_dir(&programs).unwrap();
    let script = programs.join("task");
    let interpreter = programs.join("interpreter");
    fs::write(
        &script,
        format!(
            "#!{}\nprintf '%s\\n%s\\n' \"$0\" \"$1\" > script-result\n",
            interpreter.display()
        ),
    )
    .unwrap();
    fs::write(
        &interpreter,
        br#"#!/usr/bin/bash
set -eu
: > interpreter-ready
while [[ ! -e resume ]]; do /usr/bin/sleep 0.01; done
/usr/bin/stat -c '%d:%i' "$1" > reopened-object
exec /usr/bin/bash "$@"
"#,
    )
    .unwrap();
    for program in [&script, &interpreter] {
        fs::set_permissions(program, fs::Permissions::from_mode(0o750)).unwrap();
    }
    let original = fs::metadata(&script).unwrap();
    let plan = LaunchPlan::prepare(
        fixture
            .snapshot_with_reads(&[], &[&script, &interpreter])
            .unwrap(),
        LaunchSpec::new([script.as_os_str(), "argument".as_ref()]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    let launcher = Launcher::new().unwrap();
    let result = thread::scope(|scope| {
        let executing = scope.spawn(|| {
            let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(8)), None));
            launcher.execute_controlled(plan, control).unwrap()
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fixture.work("interpreter-ready").exists() {
            assert!(!executing.is_finished(), "script interpreter exited early");
            assert!(
                Instant::now() < deadline,
                "script interpreter did not start"
            );
            thread::sleep(Duration::from_millis(5));
        }
        fs::rename(&script, programs.join("original")).unwrap();
        fs::write(&script, b"printf changed > replacement-ran\n").unwrap();
        fs::write(fixture.work("resume"), []).unwrap();
        executing.join().unwrap()
    });
    assert_eq!(
        result.reason,
        LaunchReason::Exited { code: 0 },
        "{result:?}"
    );
    assert_eq!(
        fs::read_to_string(fixture.work("script-result")).unwrap(),
        format!("{}\nargument\n", script.display())
    );
    assert_eq!(
        fs::read_to_string(fixture.work("reopened-object")).unwrap(),
        format!("{}:{}\n", original.dev(), original.ino())
    );
    assert!(!fixture.work("replacement-ran").exists());
    assert!(!cgroup.exists());
}

#[test]
fn direct_script_under_a_shared_directory_is_refused_before_execution() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    let script = fixture.work("task");
    fs::write(&script, b"#!/usr/bin/bash\n: > unexpected\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o750)).unwrap();
    // A nested file bind cannot stabilize the directory entries in the shared
    // parent mount. Even with an exact allow, this route must fail closed.
    let plan = LaunchPlan::prepare(
        fixture.snapshot_with_reads(&[], &[&script]).unwrap(),
        LaunchSpec::new([script.as_os_str()]),
    )
    .and_then(|plan| plan.compile_enforcement(&probe))
    .unwrap();
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    let result = Launcher::new().unwrap().execute(plan).unwrap();
    assert_eq!(
        result.reason,
        LaunchReason::SetupFailed {
            stage: Stage::ScriptPath,
            errno: libc::EOPNOTSUPP
        }
    );
    assert_eq!(result.exit_code, 126);
    assert!(!fixture.work("unexpected").exists());
    assert!(!cgroup.exists());
}

// Recheck the reported mount on the host. OS error text can vary by locale.
fn host_mount_unavailable(reason: &str) -> bool {
    if reason.starts_with("cannot clone unbindable mount ") {
        return true;
    }
    let (path, nsfs) = if let Some((path, _)) = reason
        .strip_prefix("namespace grant mount screening failed at ")
        .and_then(|message| message.rsplit_once(": "))
    {
        (path, false)
    } else if let Some((path, _)) = reason
        .strip_prefix("namespace grant contains unsupported pseudo-filesystem at ")
        .and_then(|message| message.rsplit_once(": nsfs ("))
    {
        (path, true)
    } else {
        return false;
    };
    let path = std::ffi::CString::new(path).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is terminated and stat points to writable storage.
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } == 0 {
        // SAFETY: statfs initialized the buffer on success.
        return nsfs && unsafe { stat.assume_init() }.f_type as u32 == libc::NSFS_MAGIC as u32;
    }
    !nsfs
        && matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM | libc::EACCES | libc::ENOTCONN)
        )
}

fn root_test_plan(
    snapshot: Arc<PolicySnapshot>,
    launch: LaunchSpec,
    probe: &ProbeReport,
) -> Option<LaunchPlan> {
    let root = snapshot.fs().writable().iter().any(|p| p == Path::new("/"));
    match LaunchPlan::prepare(snapshot, launch).and_then(|plan| plan.compile_enforcement(probe)) {
        Ok(plan) => Some(plan),
        Err(LaunchError::InvalidPlan(reason))
            if root
                && std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none()
                && host_mount_unavailable(&reason) =>
        {
            report_skip(&reason);
            None
        }
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn writable_root_access_outside_workspace_is_scoped_to_the_profile() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let outside = fixture.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("original"), b"fixture").unwrap();
    let with_root = DEFAULT_PROFILE.replacen("read_write = [", r#"read_write = ["/", "#, 1);
    let code = r#"
from pathlib import Path
import errno
import sys
directory = Path(sys.argv[1])
result = directory / 'result'
if sys.argv[2] == 'allow':
    result.write_bytes(b'shared')
    (directory / 'original').unlink()
else:
    assert not directory.exists()
    try:
        result.write_bytes(b'unexpected')
    except OSError as error:
        assert error.errno in (errno.ENOENT, errno.EACCES, errno.EROFS), error
    else:
        raise AssertionError('default profile wrote outside the workspace')
"#;
    for (source, expected) in [
        (DEFAULT_PROFILE, "deny"),
        (with_root.as_str(), "allow"),
        (DEFAULT_PROFILE, "deny"),
    ] {
        let snapshot = fixture.snapshot_from_source(source).unwrap();
        let argv = [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            code,
            outside.to_str().unwrap(),
            expected,
        ];
        let Some(plan) = root_test_plan(snapshot, LaunchSpec::new(argv), &probe) else {
            return;
        };
        let outcome = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(outcome.exit_code, 0, "expected={expected} {outcome:?}");
    }
    assert_eq!(fs::read(outside.join("result")).unwrap(), b"shared");
    assert!(!outside.join("original").exists());
}

#[test]
fn writable_root_narrowed_to_workspace_keeps_file_deny() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::write(fixture.work("secret"), b"fixture").unwrap();
    let source = fixture.source(&["${WORKSPACE}/secret"], &[]).replacen(
        "read_write = [",
        r#"read_write = ["/", "#,
        1,
    );
    let job = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_write: Some(vec![fixture.workspace.display().to_string()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let snapshot = fixture.snapshot_for_job(&source, &job).unwrap();
    assert_eq!(
        snapshot.fs().writable(),
        std::slice::from_ref(&fixture.workspace)
    );
    let code = r#"
from pathlib import Path
import errno
Path('output').write_bytes(b'ok')
for mode in ('rb', 'r+b'):
    try:
        open('secret', mode).close()
    except OSError as error:
        assert error.errno == errno.EACCES or (mode == 'r+b' and error.errno == errno.EROFS), error
    else:
        raise AssertionError(mode)
"#;
    let launch = LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]);
    let plan = root_test_plan(snapshot, launch, &probe).unwrap();
    let outcome = Launcher::new().unwrap().execute(plan).unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(fixture.work("secret")).unwrap(), b"fixture");
    assert_eq!(fs::read(fixture.work("output")).unwrap(), b"ok");
}

#[test]
fn writable_root_preserves_private_views_and_nested_protections() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.work("readonly/output")).unwrap();
    fs::create_dir(fixture.work("hidden")).unwrap();
    fs::write(fixture.work("secret"), b"fixture").unwrap();
    std::os::unix::fs::symlink("secret", fixture.work("link")).unwrap();
    let source = fixture
        .source(&["${WORKSPACE}/secret", "${WORKSPACE}/hidden"], &[])
        .replace(
            r#"devices_default = "allow""#,
            r#"devices_default = "deny""#,
        )
        .replace(
            r#"read_write = ["${WORKSPACE}", "${SANDBOX_TMP}"]"#,
            r#"read_write = ["/", "${WORKSPACE}/readonly/output"]"#,
        );
    let snapshot = fixture.snapshot_from_source(&source).unwrap();
    assert!(snapshot.fs().writable().contains(&PathBuf::from("/")));
    let code = r#"
from pathlib import Path
import os
assert os.getpid() == int(os.readlink('/proc/self'))
assert not Path('/sys/kernel').exists()
assert os.statvfs('/dev').f_flag & os.ST_RDONLY
assert os.statvfs('readonly').f_flag & os.ST_RDONLY
for path in ('secret', 'link'):
    try:
        Path(path).read_bytes()
    except PermissionError:
        pass
    else:
        raise AssertionError(path)
try:
    os.listdir('hidden')
except PermissionError:
    pass
else:
    raise AssertionError('hidden')
Path('output').write_bytes(b'shared')
Path('readonly/output/result').write_bytes(b'exception')
"#;
    let launch = LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]);
    let Some(plan) = root_test_plan(snapshot, launch, &probe) else {
        return;
    };
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(5)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(fixture.work("secret")).unwrap(), b"fixture");
    assert_eq!(fs::read(fixture.work("output")).unwrap(), b"shared");
    assert_eq!(
        fs::read(fixture.work("readonly/output/result")).unwrap(),
        b"exception"
    );
}

#[test]
fn writable_root_pins_only_declared_readonly_links() {
    use std::os::unix::fs::symlink;
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    fs::create_dir(fixture.work("readonly")).unwrap();
    fs::write(fixture.work("readonly/data"), b"original").unwrap();
    fs::write(fixture.work("readonly/secret"), b"hidden").unwrap();
    fs::create_dir(fixture.work("links")).unwrap();
    let directory = fixture.work("links/dir");
    let file = fixture.work("links/file");
    symlink("../readonly", &directory).unwrap();
    symlink(fixture.work("readonly/data"), &file).unwrap();
    let source = fixture
        .source(&["${WORKSPACE}/readonly/secret"], &[&directory])
        .replacen(
            "read_only_if_exists = [",
            &format!("read_only_if_exists = [{file:?}, "),
            1,
        )
        .replacen("read_write = [", r#"read_write = ["/", "#, 1);
    let snapshot = fixture.snapshot_from_source(&source).unwrap();
    let code = r#"
import errno, os, subprocess
from pathlib import Path
def refused(op, expected):
    try:
        op()
    except OSError as error:
        assert error.errno == expected, error
    else:
        raise AssertionError('protected operation succeeded')
assert os.readlink('links/dir') == '../readonly'
assert Path('links/dir/data').read_bytes() == Path('links/file').read_bytes() == b'original'
refused(lambda: Path('links/dir/secret').read_bytes(), errno.EACCES)
refused(lambda: Path('links/file').write_bytes(b'changed'), errno.EROFS)
for name in ('links/dir', 'links/file'):
    os.symlink('../readonly', 'links/new')
    refused(lambda: os.unlink(name), errno.EBUSY)
    refused(lambda: os.rename(name, 'links/moved'), errno.EBUSY)
    refused(lambda: os.replace('links/new', name), errno.EBUSY)
    os.unlink('links/new')
refused(lambda: os.rename('links', 'moved'), errno.EBUSY)
subprocess.run(['/bin/sh', '-c', 'echo ok > ran'], check=True)
"#;
    let launch = LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]);
    let Some(plan) = root_test_plan(snapshot.clone(), launch, &probe) else {
        return;
    };
    let launcher = Launcher::new().unwrap();
    let outcome = launcher.execute(plan).unwrap();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(fs::read(fixture.work("ran")).unwrap(), b"ok\n");
    assert_eq!(
        fs::read(fixture.work("readonly/data")).unwrap(),
        b"original"
    );

    // Even a replacement pointing at the same target must fail the identity check.
    let launch = LaunchSpec::new(["/bin/sh", "-c", ": > unexpected"]);
    let plan = root_test_plan(snapshot, launch, &probe).unwrap();
    fs::rename(&directory, fixture.work("original-link")).unwrap();
    symlink("../readonly", &directory).unwrap();
    let outcome = launcher.execute(plan).unwrap();
    assert_eq!(
        outcome.reason,
        LaunchReason::SetupFailed {
            stage: Stage::Namespace,
            errno: libc::ESTALE,
        }
    );
    assert!(!fixture.work("unexpected").exists());
}
