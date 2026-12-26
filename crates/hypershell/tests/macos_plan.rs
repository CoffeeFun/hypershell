#![cfg(target_os = "macos")]

use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const PROFILE: &str = include_str!("../../../tests/macos/private-views.toml");

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "hypershell-macos-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("workspace")).unwrap();
        fs::create_dir(root.join("tmp")).unwrap();
        Self(root)
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.0)
            .env("TMPDIR", self.0.join("tmp"));
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("invalid JSON: {error}: {output:?}");
    })
}

#[test]
fn run_and_check_help_show_default_profile() {
    let fixture = Fixture::new();
    let expected = format!("(default: {})", hypershell_core::policy::DEFAULT_PROFILE);
    for command in ["run", "check"] {
        let help = fixture.cli().args([command, "--help"]).output().unwrap();
        assert!(help.status.success(), "{help:?}");
        let text = String::from_utf8(help.stdout).unwrap();
        assert!(text.contains(&expected), "{command} --help: {text}");
        let short = fixture.cli().args([command, "-h"]).output().unwrap();
        assert!(short.status.success(), "{short:?}");
        assert_eq!(short.stdout, text.as_bytes());
    }
}

#[test]
fn default_agent_profile_can_modify_workspace_git_metadata() {
    let fixture = Fixture::new();
    let workspace = fixture.0.join("workspace");
    let git = workspace.join(".git");
    fs::create_dir(&git).unwrap();
    fs::write(git.join("HEAD"), "head").unwrap();
    fs::write(git.join("config"), "protected").unwrap();

    let output = fixture
        .cli()
        .args(["run", "--workspace"])
        .arg(&workspace)
        .args([
            "--",
            "/bin/bash",
            "-c",
            "/bin/rm .git/HEAD && /bin/rm .git/config && /usr/bin/touch .git/new",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!git.join("HEAD").exists());
    assert!(!git.join("config").exists());
    assert!(git.join("new").exists());
}

#[test]
fn default_agent_profile_runs_shell_pipeline_and_writes_in_workspace() {
    let fixture = Fixture::new();
    let workspace = fixture.0.join("workspace");
    let outside = fixture.0.join("outside");
    let audit = fixture.0.join("audit.jsonl");
    let output = fixture
        .cli()
        .args(["run", "--workspace"])
        .arg(&workspace)
        .arg("--audit-log")
        .arg(&audit)
        .args([
            "--",
            "bash",
            "-c",
            r#"set -e; printf abc | wc -c > count; /bin/cat count; if (printf denied > "$1"); then exit 1; fi"#,
            "bash",
        ])
        .arg(&outside)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "3");
    assert!(workspace.join("count").is_file());
    assert!(!outside.exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("cleanup could not be confirmed")
            && !stderr.contains("could not confirm cleanup"),
        "{stderr}"
    );
    let audit = fs::read_to_string(audit).unwrap();
    assert!(
        audit
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|event| event["event"] == "SandboxExited"
                && event["exit_code"] == 0
                && event["reaped"] == false),
        "{audit}"
    );
}

#[test]
fn default_agent_profile_preserves_payload_exit_status() {
    let fixture = Fixture::new();
    for code in [0, 7] {
        // Keep the audit_detail.cleanup record separate from CLI warnings on stderr.
        let output = fixture
            .cli()
            .args(["run", "--workspace"])
            .arg(fixture.0.join("workspace"))
            .arg("--audit-log")
            .arg(fixture.0.join(format!("audit-{code}.jsonl")))
            .args(["--", "/bin/bash", "-c", &format!("exit {code}")])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("cleanup"),
            "{output:?}"
        );
    }
}

#[test]
fn default_agent_profile_preserves_timeout_status_after_group_cleanup() {
    let fixture = Fixture::new();
    let output = fixture
        .cli()
        .args(["run", "--workspace"])
        .arg(fixture.0.join("workspace"))
        .args(["--timeout-ms", "250", "--", "/bin/sleep", "30"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(124), "{output:?}");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("could not be confirmed"),
        "{output:?}"
    );
}

#[test]
fn trusted_profile_can_grant_writes_outside_workspace_and_scratch() {
    let fixture = Fixture::new();
    let granted = fixture.0.join("granted");
    let denied = fixture.0.join("denied");
    fs::create_dir(&granted).unwrap();
    fs::create_dir(&denied).unwrap();
    let profile = fixture.0.join("agent.toml");
    let source = include_str!("../../../profiles/macos/tool-execution.toml")
        .replace(
            r#"read_write = ["${WORKSPACE}", "${SANDBOX_TMP}"]"#,
            &format!(
                r#"read_write = ["${{WORKSPACE}}", "${{SANDBOX_TMP}}", {}]"#,
                serde_json::to_string(&granted).unwrap()
            ),
        )
        .replace("[execution]", "[execution]\nallow_child_processes = false");
    fs::write(&profile, source).unwrap();
    let writable = granted.join("written");
    let forbidden = denied.join("written");
    let output = fixture
        .cli()
        .args(["run", "--profile"])
        .arg(&profile)
        .args(["--workspace"])
        .arg(fixture.0.join("workspace"))
        .args([
            "--",
            "/bin/bash",
            "-c",
            r#"printf ok > "$1" || exit 1; if printf forbidden > "$2"; then exit 2; fi"#,
            "bash",
        ])
        .args([&writable, &forbidden])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(&writable).unwrap(), b"ok");
    assert!(!forbidden.exists());

    let restrictions = serde_json::json!({"filesystem": {"read_write": [denied]}});
    let output = fixture
        .cli()
        .args(["run", "--profile"])
        .arg(&profile)
        .args(["--workspace"])
        .arg(fixture.0.join("workspace"))
        .args([
            "--restrictions",
            &restrictions.to_string(),
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("job.filesystem cannot grant access"),
        "{stderr}"
    );
}

#[test]
fn native_seatbelt_probe_reports_its_own_control_scope() {
    let fixture = Fixture::new();
    let output = fixture
        .cli()
        .args(["check", "--probe-only", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = json(&output);
    assert_eq!(report["backend"], "macos.seatbelt");
    let probe = &report["probe"];
    assert_eq!(probe["controls"]["isolation"], "partial");
    assert_eq!(probe["controls"]["capabilities.linux"], "not_applicable");
    assert_eq!(probe["controls"]["syscalls"], "unsupported");
    assert_eq!(probe["details"]["seatbelt"], true, "{report}");
    assert_eq!(probe["details"]["cleanup_scope"], "process_group");
}

#[test]
fn exec_rules_gate_seatbelt_without_blocking_profile_diagnostics() {
    let fixture = Fixture::new();
    let workspace = fixture.0.join("workspace");
    let profile = fixture.0.join("exec-rules.toml");
    let mut source: toml::Table = include_str!("../../../profiles/macos/tool-execution.toml")
        .replace("[execution]", "[execution]\nallow_child_processes = false")
        .parse()
        .unwrap();
    let exec_rules: toml::Table = r#"
default = "deny"
allowlist = [['/bin/echo', 'one argument']]
"#
    .parse()
    .unwrap();
    source.insert("exec_rules".into(), exec_rules.into());
    fs::write(&profile, toml::to_string(&source).unwrap()).unwrap();

    for (arguments, expected) in [
        (&["/bin/echo", "one argument"][..], 0),
        (&["/bin/echo", "one", "argument"][..], 126),
    ] {
        let output = fixture
            .cli()
            .args(["run", "--workspace"])
            .arg(&workspace)
            .arg("--profile")
            .arg(&profile)
            .arg("--")
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        if expected == 0 {
            assert_eq!(output.stdout, b"one argument\n");
        } else {
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("command permission"));
        }
    }

    let policy = profile.to_str().unwrap();
    for args in [
        ["check", "--profile", policy, "--json"],
        ["policy", "explain", policy, "--json"],
    ] {
        let output = fixture
            .cli()
            .args(args)
            .arg("--workspace")
            .arg(&workspace)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let report = json(&output);
        assert!(report["policy_hash"].is_string(), "{report}");
        assert_eq!(report["enforcement_installed"], false, "{report}");
    }
}

#[test]
fn v1_check_validates_declaration_without_preparing_seatbelt() {
    let fixture = Fixture::new();
    let policy = fixture.0.join("seatbelt.toml");
    fs::write(&policy, PROFILE).unwrap();
    let checked = fixture
        .cli()
        .args(["policy", "check"])
        .arg(&policy)
        .arg("--json")
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    let report = json(&checked);
    assert_eq!(report["schema_valid"], true);
    assert_eq!(report["document_hash"].as_str().unwrap().len(), 64);
    assert!(report["policy_hash"].is_null());
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(fs::read_dir(fixture.0.join("tmp")).unwrap().count(), 0);
}

#[test]
fn unsupported_private_views_refuse_before_payload_and_scratch_even_without_required_controls() {
    let fixture = Fixture::new();
    let policy = fixture.0.join("seatbelt.toml");
    fs::write(
        &policy,
        PROFILE.replace(
            "required_controls = [\"identity\", \"filesystem\", \"isolation\", \"syscalls\"]",
            "required_controls = []",
        ),
    )
    .unwrap();
    let workspace = fixture.0.join("workspace");
    let audit = fixture.0.join("audit.jsonl");
    let output = fixture
        .cli()
        .args(["run", "--profile"])
        .arg(&policy)
        .arg("--workspace")
        .arg(&workspace)
        .arg("--audit-log")
        .arg(&audit)
        .args(["--", "/bin/sh", "-c", "printf executed > marker"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(126), "{output:?}");
    assert!(output.stdout.is_empty());
    let reason = String::from_utf8_lossy(&output.stderr);
    assert!(
        reason.contains("Seatbelt") && reason.contains("private"),
        "{reason}"
    );
    assert!(!workspace.join("marker").exists());
    assert!(audit.is_file());
    assert_eq!(fs::read_dir(fixture.0.join("tmp")).unwrap().count(), 0);
}

#[test]
fn audit_policy_controls_default_and_explicit_destinations() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Library/Logs/HyperShell");
    let check = || {
        let mut c = fixture.cli();
        c.env("HOME", &fixture.0)
            .args(["check", "--workspace"])
            .arg(fixture.0.join("workspace"))
            .arg("--json");
        c
    };
    let output = check().output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let run = fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
    let data = fs::read_to_string(run.join("hypershell_log.jsonl")).unwrap();
    assert!(data.contains("PolicyApplied"));
    assert!(!run.join("diagnostics.jsonl").exists());
    let explicit = fixture.0.join("explicit.jsonl");
    let result = check().arg("--audit-log").arg(&explicit).output().unwrap();
    assert!(result.status.success() && explicit.is_file(), "{result:?}");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
}

#[test]
fn audit_io_failure_keeps_check_output() {
    let fixture = Fixture::new();
    let output = fixture
        .cli()
        .args(["check", "--probe-only", "--json", "--audit-log"])
        .arg(fixture.0.join("missing/audit.jsonl"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    json(&output);
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(
        err.contains("WARNING") && err.contains("ProbeResult"),
        "{err}"
    );
    assert!(!fixture.0.join("missing").exists());
}
