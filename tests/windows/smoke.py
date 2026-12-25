"""Run the same public Windows CLI and SDK contract against a chosen profile."""

import argparse
from contextlib import ExitStack, contextmanager
import filecmp
import json
import os
from pathlib import Path
import platform
import re
import socket
import shutil
import subprocess
import sys
import tempfile
import time


PAYLOAD = r"""
$ErrorActionPreference = 'Stop'
Set-Content -LiteralPath './result.txt' -Value 'workspace-write' -Encoding ASCII
Set-Content -LiteralPath './disposable.txt' -Value 'workspace fixture' -Encoding ASCII
Remove-Item -LiteralPath './disposable.txt'
try {
    Get-Content -LiteralPath '../private.txt' | Out-Null
    exit 19
} catch [System.UnauthorizedAccessException] {
}
try {
    Remove-Item -LiteralPath '../private.txt'
    exit 20
} catch [System.UnauthorizedAccessException] {
}
Write-Output 'windows-smoke-passed'
"""


def loopback_payload(port4, port6):
    return f"""
$ErrorActionPreference = 'Stop'
foreach ($endpoint in @(@{{host='127.0.0.1'; port={port4}}}, @{{host='::1'; port={port6}}})) {{
    $ip = [System.Net.IPAddress]::Parse($endpoint.host)
    $client = New-Object System.Net.Sockets.TcpClient -ArgumentList $ip.AddressFamily
    try {{
        $connect = $client.BeginConnect($ip, [int]$endpoint.port, $null, $null)
        if (!$connect.AsyncWaitHandle.WaitOne(1500)) {{ Write-Output 'blocked'; continue }}
        $client.EndConnect($connect)
        Write-Output 'connected'
    }} catch [System.Net.Sockets.SocketException] {{
        Write-Output 'blocked'
    }} finally {{
        $client.Dispose()
    }}
}}
"""


TREE_PAYLOAD = r"""
$ErrorActionPreference = 'Stop'
$p = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList @(
    '-NoProfile', '-NonInteractive', '-Command', '"Start-Sleep -Seconds 60"'
) -NoNewWindow -PassThru
Set-Content -LiteralPath 'descendant.pid' -Value $p.Id -Encoding ASCII
while (!(Test-Path -LiteralPath 'foreground.exit')) {
    Start-Sleep -Milliseconds 50
}
[Console]::Out.Write('stdout-tail')
[Console]::Error.Write('stderr-tail')
exit 19
"""

BINARY_PAYLOAD = r"""
$ErrorActionPreference = 'Stop'
$stdin = [Console]::OpenStandardInput()
$stdout = [Console]::OpenStandardOutput()
$stdin.CopyTo($stdout)
$stdout.Flush()
"""


def verify_mxc_streaming(sdk, workspace, shell):
    # The workload cannot finish until both prompts arrive without a newline.
    payload = r"""
$ErrorActionPreference = 'Stop'
[Console]::Out.Write('out')
[Console]::Out.Flush()
[Console]::Error.Write('err')
[Console]::Error.Flush()
while (!(Test-Path -LiteralPath 'stream.release')) {
    Start-Sleep -Milliseconds 50
}
[Console]::Out.Write('-tail')
[Console]::Error.Write('-tail')
"""
    output = {"stdout": bytearray(), "stderr": bytearray()}

    def receive(stream, data):
        output[stream].extend(data)
        if output["stdout"] == b"out" and output["stderr"] == b"err":
            (workspace / "stream.release").touch()

    result = sdk.run([*shell, payload], timeout=15, on_output=receive)
    if (result.exit_code or not result.cleanup_completed
            or result.stdout != b"out-tail" or result.stderr != b"err-tail"
            or output["stdout"] != result.stdout or output["stderr"] != result.stderr):
        raise RuntimeError(f"MXC streamed output mismatch: {result.reason}; {output!r}")


def wait_job(client, job_id):
    from hypershell.result import Result

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        response = client.request("job.wait", job_id=job_id, timeout_ms=1000)
        if response["type"] == "job.done":
            return Result.from_wire(response)
    raise RuntimeError("job did not reach a terminal state")


def start_tree(client, workspace, selector, shell):
    from hypershell.result import Result

    fields = {"workspace": str(workspace)}
    profile = Path(selector)
    if profile.is_file():
        fields["source"] = profile.read_text(encoding="utf-8")
    else:
        fields["profile"] = selector
    policy = client.request("policy.register", **fields)
    started = client.request(
        "job.run", instance_id=policy["instance_id"], generation=policy["generation"],
        argv=[*shell, TREE_PAYLOAD], cwd=str(workspace), timeout_ms=30_000,
    )
    pid_file = workspace / "descendant.pid"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            pid = int(pid_file.read_text(encoding="ascii"))
        except (FileNotFoundError, PermissionError, ValueError):
            event = client.request("job.wait", job_id=started["job_id"], timeout_ms=50)
            if event["type"] == "job.done":
                result = Result.from_wire(event)
                raise RuntimeError(f"descendant did not start: {result.reason}; {result.stderr!r}")
            time.sleep(0.05)
        else:
            return started["job_id"], pid
    raise RuntimeError("workload did not start a descendant")


@contextmanager
def observe_descendant(pid, mode, directory):
    if directory is not None:
        from legacy_tree_observer import publish, receive

        key = mode.replace(" ", "-")
        publish(directory / f"{key}.request", {"pid": pid})
        ack = receive(directory / f"{key}.ack", 8)
        if ack.get("pid") != pid or not ack.get("alive"):
            raise RuntimeError(f"descendant not observed alive: {ack}")
        yield
        publish(directory / f"{key}.action", {"pid": pid})
        result = receive(directory / f"{key}.result", 8)
        if result.get("pid") != pid or not result.get("exited"):
            raise RuntimeError(f"descendant survived cleanup: {result}")
        return

    from ctypes import WinDLL, WinError, get_last_error, wintypes

    kernel = WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    process = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not process:
        raise WinError(get_last_error())
    try:
        if kernel.WaitForSingleObject(process, 0) != 0x102:
            raise RuntimeError("descendant was not alive before cleanup")
        yield
        if kernel.WaitForSingleObject(process, 3000) != 0:
            raise RuntimeError("descendant survived cleanup")
    finally:
        kernel.CloseHandle(process)


def verify_tree_cleanup(runtime, workspace, selector, shell, mode, observer_directory=None):
    from hypershell.client import Client

    with Client(binary=runtime) as client:
        job_id, pid = start_tree(client, workspace, selector, shell)
        with observe_descendant(pid, mode, observer_directory):
            if mode == "disconnect":
                client.close()
            else:
                if mode == "cancel":
                    client.request("job.kill", job_id=job_id)
                else:
                    (workspace / "foreground.exit").touch()
                result = wait_job(client, job_id)
                expected = "killed" if mode == "cancel" else "exited"
                if result.reason["kind"] != expected or not result.cleanup_completed:
                    raise RuntimeError(f"{mode} did not confirm process-tree cleanup: {result.reason}")
                if mode == "foreground exit":
                    if result.exit_code != 19 or result.reason != {"kind": "exited", "code": 19}:
                        raise RuntimeError(f"foreground exit status changed: {result.reason}")
                    if result.stdout != b"stdout-tail" or result.stderr != b"stderr-tail":
                        raise RuntimeError(f"foreground exit lost output: {result.stdout!r}; {result.stderr!r}")


def workspace_smoke_passed(workspace, exit_code, stdout):
    result = workspace / "result.txt"
    host_fixture = workspace.parent / "private.txt"
    return (exit_code == 0
            and b"windows-smoke-passed" in stdout.splitlines()
            and result.is_file()
            and result.read_text(encoding="ascii").strip() == "workspace-write"
            and not (workspace / "disposable.txt").exists()
            and host_fixture.is_file()
            and host_fixture.read_text(encoding="ascii") == "host fixture")


def wall_time_smoke(runtime, workspace, shell, *, long_run=False):
    seconds = 125 if long_run else 2
    source = subprocess.run(
        [str(runtime), "profile", "show", "windows-tool-execution"],
        check=True, capture_output=True, timeout=30,
    ).stdout.decode("utf-8")
    profile = workspace.parent / "wall-time.toml"
    cli = [str(runtime), "run", "--workspace", str(workspace), "--profile", str(profile)]
    for wall, options, script, expected in [
        ("unlimited", [], f"Start-Sleep -Seconds {seconds}; Write-Output ready", 0),
        ("unlimited", ["--timeout-ms", "300"], "Start-Sleep -Seconds 5", 124),
        ("300ms", [], "Start-Sleep -Seconds 5", 124),
        ("300ms", ["--timeout-ms", "301"], "Write-Output unexpected", 126),
    ]:
        policy, count = re.subn(r'(?m)^wall_time = "[^"]+"', f'wall_time = "{wall}"', source)
        if count != 1:
            raise RuntimeError("missing or ambiguous wall_time in MXC profile")
        profile.write_bytes(policy.encode("utf-8"))
        result = subprocess.run([*cli, *options, "--", *shell, script],
                                cwd=workspace, capture_output=True, timeout=seconds + 30)
        if result.returncode != expected or (expected == 0 and result.stdout.strip() != b"ready"):
            raise RuntimeError(f"unexpected MXC wall_time result for {wall}: {result!r}")


def exec_rules_smoke(runtime, workspace, shell, *, sdk):
    # Exercise the native Windows profile with overlapping allow and deny rules.
    shown = subprocess.run(
        [str(runtime), "profile", "show", "windows-tool-execution"],
        check=True, capture_output=True, timeout=30,
    )
    allowed = [*shell, "Write-Output 'one argument'"]
    denied = [*shell, "Set-Content -LiteralPath 'permission marker.txt' -Value unexpected"]
    program = Path(denied[0])
    deny_rule = [str(program.with_suffix(program.suffix.swapcase())), *denied[1:]]
    source = shown.stdout.decode("utf-8").partition("\n[exec_rules]")[0] + (
        "\n[exec_rules]\ndefault = 'deny'\n"
        f"allowlist = {json.dumps([allowed, denied], ensure_ascii=False)}\n"
        f"denylist = {json.dumps([deny_rule], ensure_ascii=False)}\n"
    )
    profile = workspace.parent / "exec-rules.toml"
    profile.write_bytes(source.encode("utf-8"))
    marker = workspace / "permission marker.txt"
    context = ["--workspace", str(workspace)]
    cli = [str(runtime), "run", *context, "--profile", str(profile), "--"]

    blocked = subprocess.run([*cli, *denied], capture_output=True, timeout=30)
    if (blocked.returncode != 126 or b"exec_rules.denylist[0]" not in blocked.stderr
            or blocked.stdout or marker.exists()):
        raise RuntimeError(f"Windows CLI did not reject the command: {blocked!r}")
    passed = subprocess.run([*cli, *allowed], capture_output=True, timeout=150)
    if passed.returncode or passed.stdout.strip() != b"one argument":
        raise RuntimeError(f"Windows CLI did not allow the exact command: {passed!r}")

    for diagnostic in (["check", "--profile"], ["policy", "explain"]):
        checked = subprocess.run(
            [str(runtime), *diagnostic, str(profile), "--json", *context],
            capture_output=True, timeout=30,
        )
        if checked.returncode:
            raise RuntimeError(f"Windows diagnostics failed for a strict permission profile: {checked!r}")
        report = json.loads(checked.stdout)
        if not report["policy_hash"] or report["enforcement_installed"]:
            raise RuntimeError(f"Windows diagnostics did not report preparation only: {report!r}")

    if sdk:
        from hypershell import HypershellError
        from hypershell.client import Client

        with Client(binary=runtime) as client:
            registered = client.request("policy.register", source=source, workspace=str(workspace))
            policy = {key: registered[key] for key in ("instance_id", "generation")}
            try:
                client.request("job.run", **policy, argv=denied)
            except HypershellError as error:
                if (error.code, error.exit_code) != ("command_permission_denied", 126):
                    raise
                if "exec_rules.denylist[0]" not in str(error):
                    raise RuntimeError(f"Windows IPC did not report the deny rule: {error}") from error
                if "job_id" in error.details:
                    raise RuntimeError("Windows IPC created a task for a rejected command") from error
            else:
                raise RuntimeError("Windows IPC accepted a denied command")
            if client.request("job.list")["jobs"] or marker.exists():
                raise RuntimeError("Windows IPC rejection had side effects")
            started = client.request("job.run", **policy, argv=allowed)
            result = wait_job(client, started["job_id"])
            if result.exit_code or result.stdout.strip() != b"one argument":
                raise RuntimeError(f"Windows IPC did not allow the exact command: {result.reason}")
    print("PASS: native Windows execution rules and diagnostics")


def launch_failure_passed(exit_code, stdout, diagnostic):
    return exit_code == 125 and stdout == b"" and bool(diagnostic.strip())


def supports_deny_paths(runtime):
    probe = subprocess.run(
        [str(runtime), "check", "--probe-only", "--json"],
        check=True, capture_output=True, timeout=30,
    )
    return json.loads(probe.stdout)["probe"]["details"]["deny_paths"] is True


def verify_glob_deny(runtime, workspace, cli, shell):
    denied = (
        "glob/profile.pem",
        "glob/tree/nested/PROFILE.PEM",
        "glob/tree/nested/JOB1.KEY",
        "glob/cache/marker.txt",
        "glob/blocked-dir/leaf/marker.txt",
        "glob/blocked-dir/readonly/marker.txt",
    )
    readable = (
        "glob/profile.pemm",
        "glob/tree/cache",
        "glob/tree/job2.key",
        "glob/tree/nested/deep/job3.key",
    )
    for name in (*denied, *readable):
        path = workspace / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("marker", encoding="ascii")

    template = Path(__file__).with_name("deny-glob.toml.in").read_text(encoding="utf-8")
    profile = workspace.parent / "glob-deny.toml"
    command = [*cli, "--profile", str(profile)]

    def write_profile(patterns):
        deny = ["${WORKSPACE}/" + pattern for pattern in patterns]
        profile.write_text(template.replace("@DENY@", json.dumps(deny)), encoding="utf-8")

    def check_report(matches, removed):
        explained = subprocess.run(
            [str(runtime), "policy", "explain", str(profile), "--workspace", str(workspace), "--json"],
            check=True, capture_output=True, timeout=30,
        )
        details = json.loads(explained.stdout)["preparation"]["details"]
        patterns = details["filesystem_deny_globs"]
        counts = {Path(row["pattern"]).relative_to(workspace).as_posix(): row["matches"] for row in patterns}
        if len(patterns) != len(matches) or counts != matches:
            raise RuntimeError(f"unexpected glob match counts: {patterns!r}")
        if details.get("filesystem_deny_glob_removed_grants") != removed:
            raise RuntimeError(f"unexpected removed grants in the preparation report: {details!r}")
        if bool(details.get("filesystem_deny_glob_warnings")) != any(matches.values()):
            raise RuntimeError(f"unexpected writable ancestor warnings: {details!r}")

    def payload(blocked, allowed):
        def array(paths):
            return "@(" + ", ".join(f"'{path}'" for path in paths) + ")"
        return f"""
$ErrorActionPreference = 'Stop'
foreach ($path in {array(allowed)}) {{
    if ((Get-Content -LiteralPath $path) -ne 'marker') {{
        throw "Unexpected content: $path"
    }}
}}
foreach ($path in {array(blocked)}) {{
    try {{
        Get-Content -LiteralPath $path | Out-Null
        throw "Expected access denied: $path"
    }} catch [System.UnauthorizedAccessException] {{}}
}}
exit 0
"""

    warning = b"hypershell: warning: filesystem.deny glob match"
    zero_counts = {"glob/no-match-*.txt": 0}
    write_profile(zero_counts)
    no_matches = subprocess.run(
        [*command, "--", *shell, payload((), (*denied, *readable))],
        cwd=workspace, check=True, stderr=subprocess.PIPE, timeout=30,
    )
    if warning in no_matches.stderr:
        raise RuntimeError("zero glob matches produced a warning")
    check_report(zero_counts, {"read_only": 0, "read_write": 0})

    expected_counts = {
        "glob/**/profile.p?m": 2,
        "glob/blocked-*": 1,
        "glob/**/cache/**": 2,
        **zero_counts,
    }
    write_profile(expected_counts)
    restrictions = json.dumps({
        "filesystem": {"deny": [str(workspace / "glob" / "TrEe" / "*" / "job?.key")]},
    })
    matched = subprocess.run(
        [*command, "--restrictions", restrictions, "--", *shell, payload(denied, readable)],
        cwd=workspace, check=True, stderr=subprocess.PIPE, timeout=30,
    )
    if warning not in matched.stderr:
        raise RuntimeError("a glob match below a read-write grant did not produce a warning")
    check_report(expected_counts, {"read_only": 1, "read_write": 1})

    junction = workspace / "glob" / "terminal-link"
    subprocess.run(
        ["cmd.exe", "/d", "/c", "mklink", "/j", junction.name, str(junction.parent / "blocked-dir")],
        cwd=junction.parent, check=True, capture_output=True, timeout=30,
    )
    try:
        write_profile(["glob/terminal-*"])
        rejected = subprocess.run(
            [*command, "--", *shell, "Write-Output 'payload started'"],
            cwd=workspace, capture_output=True, encoding="utf-8", errors="replace", timeout=30,
        )
        if (
            rejected.returncode == 0 or rejected.stdout
            or "reparse point" not in rejected.stderr or "terminal-*" not in rejected.stderr
            or str(junction).casefold() not in rejected.stderr.casefold()
        ):
            raise RuntimeError(f"expected glob and junction in preparation error: {rejected.stderr}")
    finally:
        junction.rmdir()
    print("PASS: Windows glob deny enforcement, preparation warnings and reparse rejection")


def network_host(value):
    """Accept literal DNS names only. They are used in both TOML and shell commands."""
    host = value.lower().removesuffix(".")
    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in labels)):
        raise argparse.ArgumentTypeError("expected a DNS name without a scheme, path or port")
    return host


def shared_gateway_jobs(runtime, workspace, shell, count, measure=False):
    """Submit all jobs before waiting. Sandbox.run serializes calls per client."""
    from hypershell.client import Client

    with Client(binary=runtime) as client:
        policy = client.request("policy.register", profile="windows-network-proxy",
                                workspace=str(workspace))
        jobs = []
        release = workspace / "release"
        for index in range(count):
            script = f"""
$ErrorActionPreference = 'Stop'
$port = ([uri]$env:HTTPS_PROXY).Port
$c = [Net.Sockets.TcpClient]::new('127.0.0.1', $port)
$c.Dispose()
Set-Content -LiteralPath '{index}.port' -Value $port -Encoding ASCII
while (!(Test-Path -LiteralPath 'release')) {{ Start-Sleep -Milliseconds 100 }}
"""
            if count > 1:
                script += f"""
$other = [int](Get-Content -LiteralPath '{(index + 1) % count}.port')
$c = [Net.Sockets.TcpClient]::new()
try {{ $c.Connect('127.0.0.1', $other); exit 51 }}
catch {{ if ($_.Exception.GetBaseException().ErrorCode -ne 10013) {{ throw }} }}
finally {{ $c.Dispose() }}
"""
            started = client.request("job.run", instance_id=policy["instance_id"],
                                     generation=policy["generation"], argv=[*shell, script],
                                     cwd=str(workspace), timeout_ms=120_000)
            jobs.append(started["job_id"])
        deadline = time.monotonic() + 45
        while True:
            try:
                ports = {int((workspace / f"{i}.port").read_text(encoding="ascii"))
                         for i in range(count)}
                break
            except (OSError, ValueError):
                if time.monotonic() >= deadline:
                    raise RuntimeError("proxy jobs did not become ready")
                time.sleep(0.1)
        if len(ports) != count:
            raise RuntimeError("jobs received the same listener port")
        if measure:
            tool = Path(__file__).resolve().parents[2] / "tools/measure-windows-gateway-memory.ps1"
            subprocess.run([*shell[:-1], "-File", str(tool), "-ControllerId",
                            str(client._process.pid), "-Jobs", str(count)], check=True, timeout=30)
        release.touch()
        instances = set()
        for job in jobs:
            result = wait_job(client, job)
            if result.exit_code or not result.cleanup_completed:
                raise RuntimeError((job, result.stderr))
            if not measure:
                instances.add(result.execution["network_proxy"]["gateway_instance"])
        if not measure and len(instances) != 1:
            raise RuntimeError(f"expected one shared gateway, got {instances}")


def verify_network(runtime, workspace, shell, sdk, target, denied):
    """Requires outbound HTTPS, the Windows inbox curl and a Python with requests."""
    from concurrent.futures import ThreadPoolExecutor

    probe = subprocess.run([runtime, "check", "--probe-only", "--json"],
                           capture_output=True, check=True, timeout=30)
    details = json.loads(probe.stdout)["probe"]["details"]
    if set(details["network_modes"]) != {"host", "offline", "proxy"}:
        raise RuntimeError(details)
    if sdk:
        with tempfile.TemporaryDirectory(prefix="hypershell-shared-") as shared:
            shared_gateway_jobs(runtime, Path(shared), shell, 2)
    source = Path(__file__).resolve().parents[2] / "profiles/windows/network-proxy.toml"
    template = source.read_text(encoding="utf-8")
    # Resolve outside the sandbox for the direct-socket test only.
    direct_ip = socket.getaddrinfo(target, 443, type=socket.SOCK_STREAM)[0][4][0]

    def profile_for(host, filename):
        path = workspace.parent / filename
        text = template.replace('hosts = ["example.com"]', f'hosts = ["{host}"]')
        if f'hosts = ["{host}"]' not in text:
            raise RuntimeError("unexpected MXC proxy template")
        path.write_text(text, encoding="utf-8")
        return path

    primary = profile_for(target, "primary.toml")
    proxy = "windows-network-proxy" if target == "example.com" else primary
    alternate = profile_for(denied, "alternate.toml")
    inspection = workspace.parent / "inspection.toml"
    inspection.write_text(primary.read_text(encoding="utf-8")
                          .replace('mode = "passthrough"', 'mode = "authorized_termination"')
                          .replace('inspection = "l4"', 'inspection = "l7"')
                          .replace("rules = []", """
rules = [{ id = "home", endpoint = "example-https", methods = ["GET"], paths = ["/"], action = "allow" }]
""").replace("read_only = []", "read_only = " + json.dumps([str(Path(sys.executable).parent)])),
                          encoding="utf-8")

    def run(profile, script, use_sdk, deny=None):
        preamble = f"$ErrorActionPreference='Stop'; $targetHost='{target}'; $otherHost='{denied}'\n"
        argv = [*shell, preamble + script]
        if use_sdk:
            from hypershell import Sandbox
            with (Sandbox.from_file(profile, workspace=workspace) if isinstance(profile, Path)
                  else Sandbox(profile=profile, workspace=workspace)) as sandbox:
                result = sandbox.run(argv)
                if not result.cleanup_completed:
                    raise RuntimeError("network job cleanup failed")
                if profile in (proxy, alternate, inspection):
                    report = result.execution["network_proxy"]
                    tls = "authorized_termination" if profile == inspection else "passthrough"
                    ca = "${SANDBOX_TMP}/hypershell-gateway/proxy-ca.pem" if profile == inspection else None
                    if (report["attribution"] != "dedicated_listener" or report["tls"] != tls
                            or report["gateway"] != "shared" or not report["gateway_instance"]
                            or report["ca_bundle"] != ca):
                        raise RuntimeError(report)
                    if deny is None and not any(e["reason"] == "sni_mismatch" and e["domain"] == target
                                                for e in result.execution["network_proxy_audit"]):
                        raise RuntimeError("missing forged SNI audit")
                if deny and not any(e["domain"] == deny and e["action"] == "deny"
                                    for e in result.execution["network_proxy_audit"]):
                    raise RuntimeError(result.execution)
        else:
            result = subprocess.run([runtime, "run", "--workspace", workspace,
                                     "--profile", profile, "--", *argv],
                                    capture_output=True, timeout=150)
        status = result.exit_code if use_sdk else result.returncode
        if status != 0:
            raise RuntimeError((profile, result.stdout, result.stderr))
        for line in result.stdout.decode(errors="replace").splitlines():
            if line.startswith("endpoint="):
                with socket.socket() as sock:
                    sock.settimeout(2)
                    if sock.connect_ex(("127.0.0.1", int(line.split("=")[1]))) == 0:
                        raise RuntimeError("proxy listener survived termination")
            elif line.startswith("scratch=") and Path(line[8:]).exists():
                raise RuntimeError("scratch survived termination")
            elif line.startswith(("WinHTTP", "System DNS")):
                print(line)

    curl = r'& "$env:SystemRoot\System32\curl.exe" --max-time 15 -sS -o NUL '
    get = curl + f" -f https://{target}/\n"
    cleanup = """
Write-Output "endpoint=$(([uri]$env:HTTPS_PROXY).Port)"
Write-Output "scratch=$env:TEMP"
"""
    direct = """
function Check-Blocked($address, $port) {
    $ip=[Net.IPAddress]::Parse($address)
    $c=[Net.Sockets.TcpClient]::new($ip.AddressFamily)
    try { $c.Connect($ip,$port); throw "unexpected direct connection" }
    catch { if ($_.Exception.GetBaseException().ErrorCode -ne 10013) { throw } }
    finally { $c.Dispose() }
}
"""
    with socket.socket() as v4, socket.socket(socket.AF_INET6) as v6:
        v4.bind(("127.0.0.1", 0))
        v6.bind(("::1", 0))
        v4.listen()
        v6.listen()
        ports = (v4.getsockname()[1], v6.getsockname()[1])
        for use_sdk in ([False, True] if sdk else [False]):
            for profile, expected, expect_https in [
                    ("windows-tool-execution", "blocked", "$false"),
                    ("windows-network-host", "connected", "$true")]:
                run(profile, "$checks = & { " + loopback_payload(*ports) + "}\n"
                    + f"if ($checks.Count -ne 2 -or ($checks -ne '{expected}')) {{exit 31}}\n"
                    + get + f"if (($LASTEXITCODE -eq 0) -ne {expect_https}) {{exit 32}}\nexit 0", use_sdk)

            # Windows may silently discard UDP even when Send succeeds.
            # Verify delivery with a host control on the same non-loopback address.
            with ExitStack() as stack:
                sender = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sender.connect((socket.gethostbyname(target), 53))
                local_ip = sender.getsockname()[0]
                receivers = []
                for port in (53, 853):
                    receiver = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    receiver.bind((local_ip, port))
                    receiver.settimeout(2)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                        control.sendto(b"control", receiver.getsockname())
                    if receiver.recv(64) != b"control":
                        raise RuntimeError("UDP control failed")
                    receivers.append(receiver)
                run(proxy, cleanup + direct + f"""
Check-Blocked '127.0.0.1' {ports[0]}
Check-Blocked '::1' {ports[1]}
Check-Blocked '{direct_ip}' 443
$ip=[Net.IPAddress]::Parse('{local_ip}')
foreach ($port in 53,853) {{
    Check-Blocked '{direct_ip}' $port
    $udp=[Net.Sockets.UdpClient]::new($ip.AddressFamily)
    try {{
        $ep=[Net.IPEndPoint]::new($ip,$port)
        $udp.Connect($ep)
        [void]$udp.Send([byte[]]@(0),1)
    }} catch {{ if ($_.Exception.GetBaseException().ErrorCode -ne 10013) {{ throw }} }}
    finally {{ $udp.Dispose() }}
}}
try {{ [void][Net.Dns]::GetHostAddresses($otherHost); Write-Output 'System DNS resolved' }}
catch [Net.Sockets.SocketException] {{ Write-Output 'System DNS unavailable' }}
""" + get + r"""
if ($LASTEXITCODE) {exit 34}
try {
    $r=Invoke-WebRequest -UseBasicParsing -Uri https://$targetHost/ -TimeoutSec 15
    if ($r.StatusCode -ne 200) {exit 35}
    Write-Output 'WinHTTP/PowerShell auto proxy succeeded'
} catch {
    if ($PSVersionTable.PSVersion.Major -ge 6) {throw}
    Write-Output 'WinHTTP/PowerShell requires explicit proxy'
}
$proxyUri=[uri]$env:HTTPS_PROXY
$c=[Net.Sockets.TcpClient]::new('127.0.0.1',$proxyUri.Port)
$s=$c.GetStream()
$s.ReadTimeout=5000
$header=[Text.Encoding]::ASCII.GetBytes("CONNECT ${targetHost}:443 HTTP/1.1`r`nHost: $targetHost`r`n`r`n")
$s.Write($header,0,$header.Length)
$head=''
while (!$head.EndsWith("`r`n`r`n")) { $b=$s.ReadByte(); if ($b -lt 0) {exit 36}; $head+=[char]$b }
if (!$head.StartsWith('HTTP/1.1 200')) {exit 37}
$tls=[Net.Security.SslStream]::new($s,$false,{ $true })
try { $tls.AuthenticateAsClient($otherHost); exit 38 } catch { if ($_.Exception.GetBaseException() -is [TimeoutException]) {throw} }
$c.Dispose()
exit 0
""", use_sdk)

                for receiver in receivers:
                    receiver.settimeout(0.25)
                    try:
                        receiver.recv(64)
                    except socket.timeout:
                        continue
                    raise RuntimeError(f"direct UDP reached {receiver.getsockname()}")
                print("Direct DNS blocked (TCP/UDP 53/853)")

            def isolated(profile, allow, deny, marker, peer):
                run(profile, cleanup + direct + f"""
Set-Content -LiteralPath '{marker.name}.tmp' -Value ([uri]$env:HTTPS_PROXY).Port
Move-Item -LiteralPath '{marker.name}.tmp' -Destination '{marker.name}'
while (!(Test-Path '{peer.name}')) {{ Start-Sleep -Milliseconds 50 }}
Check-Blocked '127.0.0.1' ([int](Get-Content '{peer.name}'))
{curl} -f https://{allow}/
if ($LASTEXITCODE) {{exit 39}}
$code={curl} -w '%{{http_connect}}' https://{deny}/
if ($code -ne '403') {{exit 40}}
exit 0
""", use_sdk, deny)

            first, second = workspace / "primary.port", workspace / "alternate.port"
            for marker in (first, second):
                marker.unlink(missing_ok=True)
            with ThreadPoolExecutor(2) as pool:
                a = pool.submit(isolated, proxy, target, denied, first, second)
                b = pool.submit(isolated, alternate, denied, target, second, first)
                a.result()
                b.result()

            check = f"""import os,requests
assert os.path.isfile(os.environ['REQUESTS_CA_BUNDLE'])
url='https://{target}/'
assert requests.get(url,timeout=12).status_code==200
assert requests.get(url+'blocked',timeout=12).status_code==403
assert requests.post(url,timeout=12).status_code==403
"""
            run(inspection, cleanup + f"& '{sys.executable}' -c @'\n{check}\n'@\n"
                + "if ($LASTEXITCODE) {exit 41}\n"
                + "try { Invoke-WebRequest -UseBasicParsing -Proxy $env:HTTPS_PROXY "
                + "-Uri https://$targetHost/; exit 42 } catch {}\nexit 0", use_sdk, target)


def verify_limit_reports(runtime, workspace, selector, shell):
    from hypershell.client import Client

    with Client(binary=runtime) as client:
        policy = client.request("policy.register", profile=selector, workspace=str(workspace))
        hashes = set()
        defaults = dict(max_memory_bytes=2 << 30, max_cpu_percent=50, max_processes=128)
        for overrides in ({}, {"max_processes": 1, "max_memory_bytes": (512 << 20) + 1}):
            started = client.request(
                "job.run", instance_id=policy["instance_id"], generation=policy["generation"],
                argv=[*shell, "exit 0"], cwd=str(workspace), **overrides,
            )
            budget = started["enforcement"]["details"]["resource_budget"]
            expected = {**defaults, **overrides}
            if overrides:
                expected["max_memory_bytes"] = 512 << 20
            if budget["resources"] != expected:
                raise RuntimeError(f"unexpected Windows limits {budget}")
            hashes.add(started["policy_hash"])
            if wait_job(client, started["job_id"]).exit_code:
                raise RuntimeError("limited job failed")
        if len(hashes) != 2:
            raise RuntimeError("policy hash omitted resource limits")


def verify_resource_limits(cli, workspace, shell):
    from concurrent.futures import ThreadPoolExecutor

    def run(script, *options):
        result = subprocess.run(
            [*cli, *options, "--", *shell, "$ErrorActionPreference='Stop';" + script],
            cwd=workspace, capture_output=True, timeout=90,
        )
        if result.returncode:
            raise RuntimeError(f"resource test failed ({result.returncode}) {result.stderr!r}")
        return result.stdout.strip()

    memory = """
    $m = [Runtime.InteropServices.Marshal]
    $first = $m::AllocHGlobal(240MB)
    try { $extra = $m::AllocHGlobal(320MB); exit 21 }
    catch [OutOfMemoryException] { [Console]::Write('x' * 65536) }
    $m::FreeHGlobal($first)
    $again = $m::AllocHGlobal(240MB)
    $m::FreeHGlobal($again)
    """
    if run(memory, "--max-memory-bytes", str((512 << 20) + 1)) != b"x" * 65536:
        raise RuntimeError("incomplete relay after memory exhaustion")

    # The two allocations each fit alone. Hold the child's commit until
    # the parent confirms the aggregate cap, then reclaim its memory.
    aggregate = r"""
    $info = [Diagnostics.ProcessStartInfo]::new("$PSHOME\powershell.exe",
        '-NoProfile -Command $a=[Runtime.InteropServices.Marshal]::AllocHGlobal(280MB); [Console]::WriteLine(1); [Console]::ReadLine()')
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.CreateNoWindow = $true
    $child = [Diagnostics.Process]::Start($info)
    if ($child.StandardOutput.ReadLine() -ne '1') { exit 24 }
    $m = [Runtime.InteropServices.Marshal]
    try { $a = $m::AllocHGlobal(280MB); exit 25 }
    catch [OutOfMemoryException] { if ($child.HasExited) { exit 26 } }
    $child.StandardInput.Close()
    $child.WaitForExit()
    if ($child.ExitCode) { exit 27 }
    $a = $m::AllocHGlobal(280MB)
    $m::FreeHGlobal($a)
    """
    run(aggregate, "--max-memory-bytes", str(512 << 20))

    processes = """
    function Start-ChildProcess {
        $info = [Diagnostics.ProcessStartInfo]::new("$PSHOME\\powershell.exe",
            '-NoProfile -NonInteractive -Command Start-Sleep -Seconds 2')
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        [Diagnostics.Process]::Start($info)
    }
    $p = Start-ChildProcess
    try { $q = Start-ChildProcess; if ($q) { exit 22 } }
    catch [System.Management.Automation.MethodInvocationException] {}
    $p.WaitForExit()
    if ($p.ExitCode) { exit 23 }
    $q = Start-ChildProcess
    $q.WaitForExit()
    exit $q.ExitCode
    """
    with ThreadPoolExecutor(2) as pool:
        limited = pool.submit(run, processes, "--max-processes", "2")
        single = pool.submit(run, "Write-Output single", "--max-processes", "1")
        limited.result()
        if single.result() != b"single":
            raise RuntimeError("one-process job failed")

    # One PowerShell runspace per logical processor. Measure process CPU,
    # excluding startup, and normalize by wall time and machine size.
    busy = """
    $n = [Environment]::ProcessorCount
    $workers = 1..$n | ForEach-Object {
        $w = [PowerShell]::Create()
        [void]$w.AddScript('while ($true) { [Threading.Thread]::SpinWait(10000) }')
        [void]$w.BeginInvoke()
        $w
    }
    Start-Sleep -Seconds 1
    $p = [Diagnostics.Process]::GetCurrentProcess()
    $start = $p.TotalProcessorTime
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds 5
    $used = ($p.TotalProcessorTime - $start).TotalSeconds
    $share = 100 * $used / $clock.Elapsed.TotalSeconds / $n
    foreach ($w in $workers) { $w.Stop(); $w.Dispose() }
    [Console]::Write([int]$share)
    """
    for percent in (10, 50, None):
        options = [] if percent is None else ["--max-cpu-percent", str(percent)]
        observed = int(run(busy, *options))
        expected = percent or 50
        if not expected * 0.6 <= observed <= expected * 1.25 + 2:
            raise RuntimeError(f"CPU {observed}% outside tolerance for {expected}%")
    print("PASS: Windows per-job resource limits")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource-limits", action="store_true", help="test workload resource limits")
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--profile", help="run every common case explicitly with this profile")
    parser.add_argument("--powershell", type=Path,
                        help="PowerShell executable to use for every backend (default: built-in PowerShell)")
    parser.add_argument("--sdk", action="store_true", help="exercise the installed wheel and its bundled runtime")
    parser.add_argument("--long-wall-time", action="store_true",
                        help="run unlimited MXC beyond the bundled 120-second deadline")
    parser.add_argument("--tree-observer-dir", type=Path,
                        help="use a trusted SYSTEM process to observe the exact cleanup witnesses")
    parser.add_argument("--require-deny-glob", action="store_true",
                        help="require native MXC glob deny coverage for release acceptance")
    parser.add_argument("--measure-gateway", action="store_true",
                        help="sample controller and gateway memory with 1, 4 and 16 proxy jobs")
    parser.add_argument("--require-network", action="store_true", help="verify MXC proxy confinement and HTTPS")
    parser.add_argument("--network-target", type=network_host, default="example.com",
                        help="primary HTTPS host for --require-network")
    parser.add_argument("--network-denied", type=network_host, default="example.org",
                        help="second HTTPS host, permitted only by the concurrent alternate job")
    args = parser.parse_args()
    if args.tree_observer_dir is not None:
        if not args.sdk or args.profile != "windows-legacy":
            parser.error("--tree-observer-dir requires --sdk --profile windows-legacy")
        args.tree_observer_dir = args.tree_observer_dir.resolve(strict=True)
        if not args.tree_observer_dir.is_dir() or any(args.tree_observer_dir.iterdir()):
            parser.error("provide the same existing empty tree observer directory")
    if args.require_network and args.network_target == args.network_denied:
        parser.error("network acceptance requires two distinct hostnames")
    if sys.platform != "win32" or platform.machine().lower() not in {"amd64", "x86_64"}:
        parser.exit(2, "UNVERIFIED: requires a native Windows x64 runtime\n")

    runtime = args.runtime.resolve(strict=True)
    if args.sdk:
        try:
            from hypershell.client import bundled_runtime_path

            if not filecmp.cmp(runtime, bundled_runtime_path(), shallow=False):
                parser.exit(2, "UNVERIFIED: installed SDK wheel does not contain this candidate runtime.\n")
        except (ImportError, OSError, RuntimeError) as error:
            parser.exit(2, f"UNVERIFIED: cannot confirm installed SDK candidate: {error}\n")
    powershell = (args.powershell or (
        Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell"
        / "v1.0" / "powershell.exe"
    )).resolve(strict=True)
    shell = [str(powershell), "-NoProfile", "-NonInteractive", "-Command"]
    if args.measure_gateway:
        for count in (1, 4, 16):
            with tempfile.TemporaryDirectory(prefix="hypershell-memory-") as shared:
                shared_gateway_jobs(runtime, Path(shared), shell, count, measure=True)
        return 0
    requested = args.profile or "windows-tool-execution"
    profile = Path(requested)
    selector = str(profile.resolve()) if profile.is_file() else requested
    mxc_profile = selector == "windows-tool-execution"
    if args.long_wall_time and not mxc_profile:
        parser.error("--long-wall-time requires the default MXC profile")
    if args.require_network and not mxc_profile:
        parser.error("--require-network runs only with the default MXC profile")
    if args.require_deny_glob and not mxc_profile:
        parser.exit(2, "UNVERIFIED: --require-deny-glob requires the built-in windows-tool-execution profile\n")
    deny_paths = mxc_profile and supports_deny_paths(runtime)
    if args.require_deny_glob and not deny_paths:
        parser.exit(2, "UNVERIFIED: Windows MXC host lacks native deny-path support\n")
    explicit = ["--profile", selector]
    # An explicit run is identical for either backend. Omission additionally
    # tests the platform default; it is not a Legacy fallback request.
    variants = [("explicit", explicit)]
    if args.profile is None:
        variants.insert(0, ("default", []))
    with tempfile.TemporaryDirectory(prefix="hypershell-windows-") as root:
        workspace = Path(root) / "workspace"
        workspace.mkdir()
        (workspace.parent / "private.txt").write_text("host fixture", encoding="ascii")
        if args.require_network:
            verify_network(runtime, workspace, shell, args.sdk, args.network_target, args.network_denied)
        baseline = subprocess.run(shell + [PAYLOAD], cwd=workspace, timeout=30)
        if baseline.returncode != 19:
            parser.exit(2, "UNVERIFIED: host fixture must be readable from the same cwd\n")
        cli = [str(runtime), "run", "--workspace", str(workspace)]
        if args.resource_limits:
            verify_resource_limits([*cli, *explicit], workspace, shell)
            if args.sdk and not profile.is_file():
                verify_limit_reports(runtime, workspace, selector, shell)
        for mode, profile_args in variants:
            (workspace / "result.txt").unlink()
            sandbox = subprocess.run(
                [*cli, *profile_args, "--", *shell, PAYLOAD],
                cwd=workspace, capture_output=True, timeout=150,
            )
            if not workspace_smoke_passed(workspace, sandbox.returncode, sandbox.stdout):
                sys.stderr.buffer.write(sandbox.stderr)
                parser.exit(1, f"FAIL: {mode} CLI profile launch or filesystem enforcement\n")

            if selector in ("windows-legacy", "windows-tool-execution"):
                # Exercise an image created after setup, from a different launcher cwd.
                tool = workspace / "local tool.exe"
                shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe", tool)
                try:
                    launcher_env = os.environ.copy()
                    launcher_env["PATH"] = str(workspace) + os.pathsep + launcher_env.get("PATH", "")
                    for command in ("whoami", "local tool", r".\local tool.exe", str(tool)):
                        direct = subprocess.run(
                            [*cli, *profile_args, "--", command],
                            cwd=workspace.parent, env=launcher_env, capture_output=True, timeout=30,
                        )
                        if direct.returncode or not direct.stdout.strip():
                            sys.stderr.buffer.write(direct.stderr)
                            parser.exit(1, f"FAIL: {mode} dynamic executable {command!r}\n")
                finally:
                    tool.unlink()

            missing = str(workspace / "missing.exe")
            failed = subprocess.run(
                [*cli, *profile_args, "--max-output-bytes", "1", "--", missing],
                cwd=workspace, capture_output=True, timeout=30,
            )
            if not launch_failure_passed(failed.returncode, failed.stdout, failed.stderr):
                sys.stderr.buffer.write(failed.stderr)
                parser.exit(1, f"FAIL: {mode} CLI did not report a process launch failure")

        # These checks exercise the MXC profile only.
        if mxc_profile:
            wall_time_smoke(runtime, workspace, shell, long_run=args.long_wall_time)
            exec_rules_smoke(runtime, workspace, shell, sdk=args.sdk)
            if deny_paths:
                verify_glob_deny(runtime, workspace, cli, shell)
        if args.sdk:
            from hypershell import Executor, HypershellError, Sandbox

            def selected_sandbox():
                return (Sandbox.from_file(selector, workspace=workspace) if profile.is_file()
                        else Sandbox(profile=selector, workspace=workspace))

            sdk_variants = [("explicit", selected_sandbox)]
            if args.profile is None:
                sdk_variants.insert(0, ("default", lambda: Sandbox(workspace=workspace)))
            for mode, make_sandbox in sdk_variants:
                (workspace / "result.txt").unlink()
                with make_sandbox() as sdk:
                    checked = sdk.run([*shell, PAYLOAD])
                    if (not workspace_smoke_passed(workspace, checked.exit_code, checked.stdout)
                            or not checked.cleanup_completed):
                        raise RuntimeError(f"{mode} SDK profile failed: {checked.reason}; {checked.stderr!r}")
                    for status in (256, -1073741515):
                        exited = sdk.run([*shell, f"exit {status}"])
                        if (exited.exit_code != status
                                or exited.reason != {"kind": "exited", "code": status}):
                            raise RuntimeError(f"SDK changed the Windows exit status: {exited.reason}")
                    failed = sdk.run([missing], max_output_bytes=1)
                    if (failed.pid is not None
                            or failed.reason["kind"] != "runtime_error"
                            or not launch_failure_passed(
                                failed.exit_code, failed.stdout, failed.reason.get("message") or "",
                            )):
                        raise RuntimeError(f"{mode} SDK did not report a process launch failure: {failed.reason}")

            with selected_sandbox() as sdk, socket.socket(socket.AF_INET) as ipv4, socket.socket(socket.AF_INET6) as ipv6:
                for name in (".agents", ".codex"):
                    directory = workspace / name
                    directory.mkdir()
                    marker = directory / "protected.txt"
                    marker.write_text("host-only write", encoding="ascii")
                    checked = sdk.run([*shell, (
                        "$ErrorActionPreference='Stop'; "
                        f"Get-Content -LiteralPath '{name}/protected.txt'; "
                        f"try {{ Set-Content -LiteralPath '{name}/protected.txt' -Value 'changed'; exit 19 }} "
                        "catch [System.UnauthorizedAccessException] { exit 0 }"
                    )], filesystem={"read_only": []})
                    if (checked.exit_code or checked.stdout.strip() != b"host-only write"
                            or marker.read_text(encoding="ascii") != "host-only write"):
                        raise RuntimeError(f"{name} was not readable and write-protected")
                ipv4.bind(("127.0.0.1", 0))
                ipv6.bind(("::1", 0))
                ipv4.listen()
                ipv6.listen()
                payload = loopback_payload(ipv4.getsockname()[1], ipv6.getsockname()[1])
                baseline = subprocess.run([*shell, payload], capture_output=True, timeout=15)
                if baseline.returncode or baseline.stdout.splitlines() != [b"connected", b"connected"]:
                    parser.exit(2, "UNVERIFIED: IPv4 and IPv6 host controls must connect\n")
                offline = sdk.run([*shell, payload])
                if offline.exit_code or offline.stdout.splitlines() != [b"blocked", b"blocked"]:
                    raise RuntimeError("offline SDK workload did not deny both loopback connections")
                timed = sdk.run([*shell, "Start-Sleep -Seconds 60"], timeout=3)
                if timed.reason["kind"] != "timeout" or not timed.cleanup_completed:
                    raise RuntimeError("SDK timeout did not confirm cleanup")
                data = bytes(range(256)) * 1024
                echoed = sdk.run([*shell, BINARY_PAYLOAD], cwd=workspace, stdin=data)
                if echoed.exit_code or echoed.stdout != data or not echoed.cleanup_completed:
                    raise RuntimeError("SDK binary stdio round-trip failed")
                if mxc_profile:
                    verify_mxc_streaming(sdk, workspace, shell)
            # Agent-approved addition: a writable grant outside the profile,
            # with a profile read-only path nested inside it kept read-only.
            # The fixture is derived from the MXC profile, so like the other
            # MXC checks it runs only for that profile.
            if mxc_profile:
                extra = Path(root) / "extra"
                (extra / ".git").mkdir(parents=True)
                (extra / ".git" / "HEAD").write_text("ref", encoding="ascii")
                expanding = Path(root) / "expansion.toml"
                mxc_source = (Path(__file__).resolve().parents[2] / "profiles" / "windows"
                              / "tool-execution.toml").read_text(encoding="utf-8")
                if "\nread_only = []\n" not in mxc_source:
                    raise RuntimeError("tool-execution.toml no longer has an empty read_only list")
                expanding.write_text(
                    mxc_source.replace("\nread_only = []\n",
                                       f"\nread_only = [{json.dumps(str(extra / '.git'))}]\n", 1),
                    encoding="utf-8",
                )
                with Sandbox.from_file(expanding, workspace=workspace) as sdk:
                    expanded = sdk.run([*shell, (
                        "$ErrorActionPreference='Stop'; "
                        f"Set-Content -LiteralPath '{extra / 'out.txt'}' -Value 'written'; "
                        f"try {{ Set-Content -LiteralPath '{extra / '.git' / 'HEAD'}' -Value 'x'; exit 19 }} "
                        "catch [System.UnauthorizedAccessException] { exit 0 }"
                    )], filesystem={"add_read_write": [str(extra)]})
                    if (expanded.exit_code or expanded.expansion is None
                            or not (extra / "out.txt").is_file()
                            or (extra / ".git" / "HEAD").read_text(encoding="ascii") != "ref"):
                        raise RuntimeError(f"filesystem addition failed: {expanded.reason}; {expanded.stderr!r}")
            script = workspace / "executor fixture.py"
            script.write_text("print('executor path')", encoding="utf-8")
            (workspace / "executor_fixture.py").write_text(
                "def double(value):\n    return value * 2\n", encoding="utf-8",
            )
            worker = (Executor.from_file(selector, workspace=workspace) if Path(selector).is_file()
                      else Executor(profile=selector, workspace=workspace))
            with worker as executor:
                for run, expected in [
                    (executor.run(code="print('executor code')"), b"executor code"),
                    (executor.run(path=script), b"executor path"),
                    (executor.call("executor_fixture:double", {"value": 7}), b"14"),
                ]:
                    if run.exit_code or run.stdout.strip() != expected or not run.cleanup_completed:
                        raise RuntimeError(f"Executor failed: {run.reason}; {run.stderr!r}")
                try:
                    executor.run(code="pass", filesystem={"read_only": []})
                except HypershellError as error:
                    if "excludes the Python runtime installation" not in str(error):
                        raise
                else:
                    raise RuntimeError("Executor restored an excluded Python installation grant")
            for mode in ("cancel", "disconnect", "foreground exit"):
                for marker in ("descendant.pid", "foreground.exit"):
                    (workspace / marker).unlink(missing_ok=True)
                verify_tree_cleanup(runtime, workspace, selector, shell, mode,
                                    args.tree_observer_dir)
            print("PASS: SDK IPv4/IPv6 direct loopback denial, binary stdio and task cleanup")
    print("PASS: workspace write and denial of a host-readable sibling file")
    if mxc_profile and not deny_paths:
        print("SKIP: Windows MXC glob deny checks (host lacks native deny-path support)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
