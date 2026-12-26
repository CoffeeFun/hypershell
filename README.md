# Hypershell: Lightweight, Hardware-Aware, Multi-Backend Isolation for AI Agents

English | [简体中文](README.zh-CN.md)

Hypershell is an extensible sandboxing framework designed for AI agents and their execution workloads, aiming to provide lightweight, efficient, secure and hardware-aware isolation. It exposes two interfaces:

- **CLI** — launch and isolate whole agent applications (JiuwenSwarm, Hermes, OpenClaw and others).
- **Python SDK** — run high-risk tool calls and AI-generated code in isolated environments.

Backends cover Linux (user/mount namespaces, optional Landlock, seccomp, cgroups), macOS 26 arm64 (Seatbelt), and Windows 11 x64 (MXC process containers); MicroVM (firecracker) remains a planned backend. See [architecture](docs/architecture.md) and [security boundaries](SECURITY.md).

Set [memory, CPU and process limits](docs/resources.md#per-job-memory-cpu-and-process-limits) per tool call on Linux with required cgroups and on Windows.

## Platform support

| Platform | Enforcement |
|---|---|
| Linux AArch64 / x86_64 | User/mount namespaces, optional Landlock, seccomp, cgroup v2; static musl runtime |
| macOS 26 arm64 | Native Seatbelt runtime |
| Windows 11 x64 | MXC process containers with offline, host or proxy networking and Job Object supervision |

Policy v1 and the controller are shared; each build links its native backend. How every platform maps the shared policy — resource modes, command rules, the Windows MXC mapping — is covered in [platform enforcement](#platform-enforcement).

Credential resolution is off by default. A trusted host can enable it with `hypershell serve --stdio --credential-endpoint ENDPOINT`. A controller advertising [credential_ref.v1](docs/protocol.md#credential_refv1) can resolve a tool reference through a trusted local service for one command. Isolate the service endpoint from all jobs or require independent controller authentication. Protected requests reject nonempty `env` before lookup. Put fixed tool settings in the trusted policy. The command and its children can read the granted variable. Protected jobs return structured status with empty output. Ordinary jobs are unchanged.

## Quick start

Install the latest [release](https://gitcode.com/openeuler/hypershell/releases) with one command: every download is verified against its SHA256 checksum, the native package (RPM/DEB on Linux) is installed, and a `.venv` with the Python SDK is created.

Linux x86_64/AArch64 and macOS arm64:

```bash
curl -fsSL https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.sh | bash
```

Windows x64 (PowerShell; `-AddPath` puts `hypershell.exe` on the user PATH for
new terminals, matching the Linux experience — plain `irm ... | iex` installs
the same files without touching PATH):

```powershell
& ([scriptblock]::Create((irm https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.ps1))) -AddPath
```

Run the first sandboxed command. Linux (system runtime from the package):

```bash
hypershell run /bin/sh -c 'echo hello'
```

macOS — the SDK wheel bundles the runtime; run the SDK example in
[Python SDK](#python-sdk) (macOS needs a no-fork profile copy, shown there).

Windows setup verifies MXC first. If PSEC is absent, administrator approval
allows [Legacy setup](docs/windows-legacy.md) and a local logon grant for the
dedicated worker when required. Legacy inherits system DNS. In a new project
under `C:\HSADWork`, use `hypershell run --profile windows-legacy -- powershell -NoProfile -Command "Write-Output hello"`.

For MXC, open a new terminal in a writable directory and run the command
with the default Windows tool-execution profile.

```powershell
hypershell run -- powershell -NoProfile -NonInteractive -Command "Write-Output hello"
```

CI verifies the Windows install through the SDK import on the runner;
sandboxed execution is accepted on Windows 11 x64 ([Windows acceptance](tests/windows/README.md)) and the SDK example is covered in [Python SDK](docs/python-sdk.md).

Installer options (`--version`, `--venv`, `--skip-sdk`, `--apparmor`, `--cli`) and the Windows installer (`packaging/install.ps1`) are documented in the script headers; manual and offline installation is covered in [deployment](docs/deployment.md#packaging-and-verification).

## Run an AI agent

Verified launch templates are bundled for JiuwenSwarm and the Hermes agent CLI. One command scaffolds a personalized profile, and the launch directory stays the agent's writable task workspace, so the habitual command works from any project directory.

### JiuwenSwarm

JiuwenSwarm executes in-process (no gateway delegation) but derives both its data root and its `~/.config` sidecar from HOME. The template redirects HOME into the state root — a fake home — so every home-derived path stays inside the one granted tree while the project workspace stays writable and the project's `.venv` resolves the CLI. `jiuwenswarm-start` launches the whole service stack — the web UI is the normal access path, the CLI is secondary:

```bash
hypershell profile init jiuwenswarm
cd /path/to/project && hypershell run --profile jiuwenswarm -- jiuwenswarm-start
```

### Hermes

The Hermes template binds the agent's service tree through the `agent_root = "~/.hermes"` convention:

```bash
hypershell profile init hermes
cd /path/to/project && hypershell run --profile hermes -- hermes ...
```

The personalized copy shadows the bundled template under its own name; `profile list` shows both origins.

**Confining the agent, not just its CLI.** Agent CLIs are often thin clients that delegate tool execution to a long-lived, unsandboxed gateway over a unix socket inside the agent root — a channel filesystem grants alone cannot close (the socket lives in an authorized directory). The bundled template closes it: `[syscalls] allow_from_default = ["setsid"]` allows the CLI to self-start the gateway as its own child, which lands inside the sandbox. Stop the host gateway for the duration of the run (for a systemd user service, `systemctl --user stop hermes-gateway`, then start it again afterwards) and the whole agent — model loop and every tool call — executes inside the sandbox, reusing the system-installed agent environment with no extra bootstrap. A private-home variant without the stop window is kept as a commented option in the template header. Verified end to end: `write_file` outside the grants fails with EROFS. Details and the full evidence chain are in [agent delegation](docs/agent-delegation.md).

### What the sandbox guarantees

Inside the sandbox the agent's service tree and the task workspace are the only writable areas: everything outside is read-only or invisible, the agent gets a private process view, and resource limits apply. The captured-output CLI suits non-interactive use (`--version`, `serve`); interactive TUI sessions are out of scope. The built-in Hermes template still inherits host networking; use a Linux managed-proxy policy when domain, CIDR, port, or HTTP rules are required. When the sandboxed agent CLI and its gateway/worker communicate over a local Unix socket, set `network.unix_socket_clients = "allow"`; the default remains `deny`. Both IPC peers must run inside the same sandbox netns. See the recipe header in `profiles/hermes.toml` and [network policy](docs/network.md). For other agents, start from `profile init NAME --from hermes --agent-root /path/to/agent` and adjust the grants.

## Platform enforcement

Policy v1 and the controller are shared. Each build links its native backend. Linux Process is the ordinary-user execution path and uses Landlock when available. The macOS backend probes Seatbelt and rejects v1 requirements it cannot enforce, such as private namespaces. See [policy](docs/policy.md).

Linux uses delegated cgroup v2 in the default resource mode. Deployments that enforce limits in an outer cgroup can select [external resource management](docs/resources.md#资源管理模式). Read-only grants are subject to the [Linux filesystem checks](docs/filesystem.md#namespace-文件系统视图), including the checks on nested mounts.

Optional profile `[exec_rules]` checks submitted command arguments before preparing the task sandbox on all three platforms. Deny rules take precedence; omitted rules retain existing behavior, and the default templates allow unmatched commands. See [command rules](docs/policy.md#命令权限) for configuration, examples and limits.

When the profile sets `audit.enabled = true`, `run` and `check` write `hypershell_log.jsonl` in a new directory for each invocation. Use `--audit-log PATH` to choose a different file. On Linux, `run` also attempts to record selected system call denials in the same file (`category=diagnostic`) when `audit.record_denied = true`. See [audit logs](docs/audit.md) for default paths and the behavior of `check --probe-only`.

Windows defaults to offline execution. Use `windows-network-proxy` for an HTTPS allowlist or `windows-network-host` for unrestricted networking. See [network boundaries](docs/network.md).

The Windows backend maps the shared policy onto MXC: filesystem grants and denials become container path rules, and timeout, cancellation, disconnect and foreground-exit cleanup are enforced through a Job Object. MXC capabilities are probed up front and requirements the host cannot enforce — for example `filesystem.deny` without native deny-path support — are refused rather than relaxed. The backend is wired into the CLI, `serve --stdio`, and the Python SDK, and lives in its own cargo workspace (`crates/hypershell-backend-windows`) because the MXC SDK is a git dependency; build and acceptance for Windows, including the `win_amd64` wheel, are documented in [Windows acceptance](tests/windows/README.md).

## Python SDK

Build the requested release packages with `python tools/build_release.py --artifacts rpm deb wheel`. On Linux, install the matching RPM or DEB before running the SDK example. On Ubuntu 24.04, use the opt-in AppArmor package if the default policy blocks user namespaces. See [package installation and verification](docs/deployment.md#packaging-and-verification).

Install the Python SDK and run a minimal sandbox:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
```

```python
from tempfile import TemporaryDirectory
from hypershell import Sandbox

with TemporaryDirectory() as workspace, Sandbox(workspace=workspace) as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    print(result.exit_code, result.stdout)   # result.stdout is bytes
```

On macOS the SDK wheel bundles the runtime. The default template allows child
processes, so the runtime cannot confirm full descendant cleanup by design
([macOS support gaps](docs/macos-support-gaps.md)); deriving a no-fork copy of
the registered template makes the first run verifiable:

```bash
source .venv/bin/activate
python - <<'PY'
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from hypershell import Sandbox
from hypershell.client import bundled_runtime_path

template = run([str(bundled_runtime_path()), "profile", "show",
                "macos-tool-execution"], capture_output=True, check=True).stdout
profile = Path("macos-quickstart.toml")
profile.write_text(template.decode().replace(
    "[execution]", "[execution]\nallow_child_processes = false"))

with TemporaryDirectory() as workspace:
    with Sandbox.from_file(profile, workspace=Path(workspace)) as sandbox:
        result = sandbox.run(["/bin/sh", "-c", "echo hello"],
                             timeout=5, max_output_bytes=65536)
        print("exit:", result.exit_code, "stdout:", result.stdout)
PY
```

See [Python SDK](docs/python-sdk.md) for the API and phase support.

## Build from source

Prerequisites: stable Rust (>= 1.85), a native C toolchain, `musl-tools` (cross-building aarch64 from x86_64 additionally needs `gcc-aarch64-linux-gnu` and `CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc`), Git, and Python 3.11+ for the SDK.

Build and run the CLI (ARM64 Linux example):

```bash
umask 0022
rustup target add aarch64-unknown-linux-musl
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell policy check python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run /bin/sh -c 'echo hello'
```

For x86_64, macOS, offline builds, system dependencies, permission checks and optional Lima/QEMU, see [deployment preparation](docs/deployment.md). If `check` reports that cgroup delegation is unavailable, see [cgroup delegation](docs/cgroup-delegate.md). To build and validate the Windows backend, follow [Windows acceptance](tests/windows/README.md).

## Documentation

- [CLI](docs/cli.md), [Python SDK](docs/python-sdk.md), [protocol](docs/protocol.md), [policy](docs/policy.md)
- [Security and vulnerability reports](SECURITY.md), [enforcement](docs/enforcement.md), [lifecycle](docs/lifecycle.md)
- [Filesystem](docs/filesystem.md), [network](docs/network.md), [PTY](docs/pty.md), [audit](docs/audit.md), [learn](docs/learn.md)
- [Agent delegation](docs/agent-delegation.md), [cgroup delegation](docs/cgroup-delegate.md), [Zygote template](docs/zygote-template.md), [architecture](docs/architecture.md)
- [Deployment and packaging](docs/deployment.md), [contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md)

Hypershell is licensed under [Apache-2.0](LICENSE). Third-party components retain their own licenses.
