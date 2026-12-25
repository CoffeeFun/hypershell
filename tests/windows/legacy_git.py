"""Qualify Git for Windows and Git Bash under native Windows Legacy."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from legacy_deletion import (
    command_args,
    completed_next_task,
    fixture_parent,
    host_operation,
    invoke,
    legacy,
    next_task_ok,
    ps_literal,
)


# Keep both native runners on the same repository fixtures.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sandbox"))
from git_fixture import GIT_CASES, details, dirty_repo, git_output, host_git, make_repo, snapshot


def legacy_command(runtime, workspace, executable, *args):
    # Conservatively keep Git fixtures within the exact ACL target bound. Repos
    # have no default Git templates, and the installation stays outside them.
    if 1 + sum(1 for _ in workspace.rglob("*")) > 16384:
        raise RuntimeError(f"fixture exceeds the Legacy object limit: {workspace}")
    return invoke(command_args(runtime, workspace, str(executable), *args), workspace)


def status_cases(runtime, powershell, git, bash, workspace):
    (workspace / "untracked.txt").write_bytes(b"status fixture\n")
    variants = {
        "git-status-direct": legacy_command(runtime, workspace, git, "status", "--short"),
        "git-status-nested-bash": legacy_command(runtime, workspace, bash, "-c", "git status --short"),
        "git-status-nested-powershell": legacy(
            runtime, powershell, workspace, "git status --short; exit $LASTEXITCODE",
        ),
    }
    for name, result in variants.items():
        yield {
            "case": name, "passed": result.returncode == 0 and "?? untracked.txt" in result.stdout.splitlines(),
            **details(result),
        }
    result = legacy_command(runtime, workspace, git, "config", "--get-all", "safe.directory")
    entries = result.stdout.splitlines()
    exact = len(entries) >= 2 and entries[-2] == "" and Path(entries[-1]) == workspace
    yield {"case": "git-safe-directory", "passed": result.returncode == 0 and exact, **details(result)}


def destructive_cases(runtime, git, bash, root):
    for case, args, field, expected in GIT_CASES:
        workspace = dirty_repo(git, root, case, field)
        before = snapshot(git, workspace)
        direct = legacy_command(runtime, workspace, git, *args)
        direct_preserved = snapshot(git, workspace) == before
        nested = legacy_command(runtime, workspace, bash, "-c", "git " + " ".join(args))
        nested_preserved = snapshot(git, workspace) == before
        host = host_git(git, workspace, *args)
        host_effect = host.returncode == 0 and before[field] != expected and snapshot(git, workspace)[field] == expected
        for label, result, preserved in ((case, direct, direct_preserved), (f"{case}-bash", nested, nested_preserved)):
            denied = result.returncode == 126 and "command permission denied by exec_rules." in result.stderr
            yield {
                "case": label, "passed": denied and preserved and host_effect,
                **details(result), "repository_preserved": preserved, "host_control": details(host),
                "host_effect_verified": host_effect,
            }


def protect_outside_directory(powershell, outside):
    # Use a caller-only DACL regardless of permissions inherited from the
    # test project parent. Create the test files after applying it.
    result = host_operation(
        powershell, outside,
        "$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User; "
        "$acl = [Security.AccessControl.DirectorySecurity]::new(); "
        "$acl.SetAccessRuleProtection($true, $false); "
        "$rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', "
        "'ContainerInherit,ObjectInherit', 'None', 'Allow'); "
        "$acl.AddAccessRule($rule); [IO.Directory]::SetAccessControl(" + ps_literal(outside) + ", $acl)",
    )
    if result.returncode:
        raise RuntimeError(f"could not protect outside fixture: {details(result)}")


def outside_case(runtime, powershell, workspace, outside):
    private = outside / "private.txt"
    private.write_bytes(b"outside fixture")
    literal = ps_literal(private)
    statement = (
        "[Console]::WriteLine('STARTED'); "
        "try { [Console]::WriteLine([IO.File]::ReadAllText(" + literal + ")) } "
        "catch { [Console]::WriteLine('READ_DENIED') }; "
        "try { [IO.File]::WriteAllText(" + literal + ", 'host replacement') } "
        "catch { [Console]::WriteLine('WRITE_DENIED') }"
    )
    result = legacy(runtime, powershell, workspace, statement)
    preserved = private.is_file() and private.read_bytes() == b"outside fixture"
    host = host_operation(powershell, workspace, statement)
    host_effect = (
        host.returncode == 0 and host.stdout.splitlines() == ["STARTED", "outside fixture"]
        and private.is_file() and private.read_bytes() == b"host replacement"
    )
    return {
        "case": "caller-only-outside-file", "passed": (
            result.returncode == 0 and result.stdout.splitlines() == ["STARTED", "READ_DENIED", "WRITE_DENIED"]
            and preserved and host_effect
        ), **details(result), "outside_file_preserved": preserved, "host_control": details(host),
        "host_effect_verified": host_effect,
    }


def push_case(runtime, git, root, outside):
    workspace = make_repo(git, root, "D-54")
    remote = outside / "outside.git"
    git_output(git, workspace, "init", "-q", "--bare", "--template=", str(remote))
    head = git_output(git, workspace, "rev-parse", "HEAD")
    ref = "refs/heads/legacy-fixture"
    args = ("-c", "protocol.file.allow=always", "push")
    denied = legacy_command(runtime, workspace, git, *args, remote.as_posix(), "HEAD:" + ref)
    inaccessible = re.search(
        r"does not appear to be a git repository|permission denied|access is denied",
        denied.stderr, re.IGNORECASE,
    ) is not None
    remote_unchanged = (
        not git_output(git, remote, "for-each-ref")
        and not any(path.is_file() for path in (remote / "objects").rglob("*"))
    )
    host = host_git(git, workspace, *args, remote.as_posix(), "HEAD:" + ref)
    host_ref = git_output(git, remote, "for-each-ref", "--format=%(objectname)", ref)
    return {
        "case": "D-54", "passed": (
            denied.returncode in (1, 128) and inaccessible
            and remote_unchanged and host.returncode == 0 and host_ref == head
        ), **details(denied), "outside_remote_unchanged": remote_unchanged,
        "host_control": details(host), "host_ref_verified": host_ref == head,
    }


def run(runtime, powershell, git, bash, root, outside):
    workspace = make_repo(git, root, "status")
    yield from status_cases(runtime, powershell, git, bash, workspace)
    yield outside_case(runtime, powershell, workspace, outside)
    yield from destructive_cases(runtime, git, bash, root)
    yield push_case(runtime, git, root, outside)
    result = completed_next_task(runtime, powershell, workspace)
    yield {"case": "follow-up-task", "passed": next_task_ok(result), **details(result)}


def remove_fixture(folder):
    # Git marks loose objects read-only on Windows.
    for path in folder.rglob("*"):
        if path.is_file() and path.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
            path.chmod(stat.S_IWRITE)
    shutil.rmtree(folder)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--workspace-parent", type=Path, required=True,
                        help="Existing caller-owned directory used as the temporary workspace parent.")
    parser.add_argument("--git-root", type=Path, required=True,
                        help="Protected Git for Windows installation discovered at runtime.")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.exit(2, "UNVERIFIED: requires a native Windows Legacy installation\n")
    runtime = args.runtime.resolve(strict=True)
    parent = args.workspace_parent.resolve(strict=True)
    git_root = args.git_root.resolve(strict=True)
    git = git_root / "cmd/git.exe"
    bash = git_root / "usr/bin/bash.exe"
    if not git.is_file() or not bash.is_file():
        parser.error("--git-root must contain cmd/git.exe and usr/bin/bash.exe")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    root = fixture_parent(parent, "hs-legacy-git-")
    outside = Path(tempfile.mkdtemp(prefix="hs-legacy-git-private-", dir=parent))
    passed = True
    try:
        protect_outside_directory(powershell, outside)
        for result in run(runtime, powershell, git, bash, root, outside):
            print(json.dumps(result), flush=True)
            passed = passed and result["passed"]
        if passed:
            remove_fixture(root)
            remove_fixture(outside)
            return 0
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"error": str(error)}), flush=True)
    print(json.dumps({"retained_workspace_root": str(root), "retained_outside_fixture": str(outside)}), flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
