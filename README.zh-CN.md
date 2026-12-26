# Hypershell: 面向AI Agent的轻量级、硬件亲和、多后端隔离框架

[English](README.md) | 简体中文

Hypershell 是一个面向AI Agent及其执行工作负载设计的可扩展沙箱框架，旨在提供轻量、高效、安全且硬件亲和的隔离能力。它提供两种接口：

- **CLI：** 启动并隔离整个 Agent 应用（JiuwenSwarm、Hermes、OpenClaw 等）。
- **Python SDK：** 在隔离环境中执行工具调用、AI 生成代码等高风险操作。

后端覆盖 Linux（user/mount namespace、可选 Landlock、seccomp、cgroups）、macOS 26 arm64（Seatbelt）与 Windows 11 x64（MXC 进程容器）；MicroVM（firecracker）仍是计划中的后端。详见[架构](docs/architecture.md)与[安全边界](SECURITY.md)。

Linux（required 模式）和 Windows 支持为每次工具调用设置[内存、CPU 和进程数限额](docs/resources.md#per-job-memory-cpu-and-process-limits)。

## 平台支持

| 平台 | 强制机制 |
|---|---|
| Linux AArch64 / x86_64 | user/mount namespace、可选 Landlock、seccomp、cgroup v2；静态 musl Runtime |
| macOS 26 arm64 | 原生 Seatbelt Runtime |
| Windows 11 x64 | MXC 进程容器，支持离线、宿主网络与受管代理；Job Object 监管 |

Policy v1 和控制面跨平台共享，每个平台打包独立的本机后端。各平台如何映射共享策略——资源模式、命令规则、Windows 的 MXC 映射——见[平台执行细节](#平台执行细节)。

凭据解析默认关闭。受信宿主可通过 `hypershell serve --stdio --credential-endpoint ENDPOINT` 启用。声明 [credential_ref.v1](docs/protocol.md#credential_refv1) 的控制器可通过受信的本机服务为单次命令解析工具凭据引用。部署时须隔离服务端点使所有作业均不可访问，或由服务独立验证控制器身份。受管请求携带非空 `env` 时在查询前拒绝。固定的工具配置应写入受信策略。命令及子进程可以读取获批变量。受管作业保留结构化状态，清空两路输出。普通作业保持原有行为。

## 快速开始

一条命令安装最新[发行版](https://gitcode.com/openeuler/hypershell/releases)：所有下载逐个校验 SHA256，安装系统包（Linux 为 RPM/DEB），并创建带 Python SDK 的 `.venv`。

Linux x86_64/AArch64 与 macOS arm64：

```bash
curl -fsSL https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.sh | bash
```

Windows x64（PowerShell；`-AddPath` 把 `hypershell.exe` 加入用户 PATH、
对新终端生效，与 Linux 体验一致——纯 `irm ... | iex` 安装相同文件但不改
PATH）：

```powershell
& ([scriptblock]::Create((irm https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.ps1))) -AddPath
```

运行第一条沙箱命令。Linux（包内系统 runtime）：

```bash
hypershell run /bin/sh -c 'echo hello'
```

macOS——SDK wheel 内嵌 runtime；第一条命令即 [Python SDK](#python-sdk)
的示例（macOS 需派生 no-fork 模板副本，示例中给出）。

Windows 安装器优先验证 MXC。确认缺少 PSEC 后，会请求管理员批准安装
[Legacy](docs/windows-legacy.md)，必要时仅向专用 worker 授予本地登录权限。
Legacy 沿用系统 DNS。在 `C:\HSADWork` 下新建项目目录，进入后执行
`hypershell run --profile windows-legacy -- powershell -NoProfile -Command "Write-Output hello"`。

Windows 使用 MXC 时，运行与 Linux 同形态的一行命令（新终端、可写目录内运行）；CLI 默认
profile 即 Windows tool-execution 模板：

```powershell
hypershell run -- powershell -NoProfile -NonInteractive -Command "Write-Output hello"
```

CI 在 Windows runner 上经 SDK 导入验证安装；沙箱执行的权威验收在
Windows 11 x64（[Windows 验收](tests/windows/README.md)），SDK 示例见
[Python SDK](docs/python-sdk.md)。

安装器选项（`--version`、`--venv`、`--skip-sdk`、`--apparmor`、`--cli`）与 Windows 安装器（`packaging/install.ps1`）见两个脚本头部说明；手工安装与离线部署见[部署与打包](docs/deployment.md#packaging-and-verification)。

## 运行 AI Agent

内置 JiuwenSwarm 与 Hermes agent CLI 两个验证过的启动模板。一条命令生成个性化 profile，启动目录保持为 agent 可读写的任务 workspace，在任意项目目录用 agent 习惯的原生命令运行。

### JiuwenSwarm

JiuwenSwarm 进程内执行（无网关委托），但数据根与 `~/.config` sidecar 都从 HOME 派生。模板把 HOME 重定向进状态根（fake home），使所有 HOME 派生路径收进唯一授权树，同时项目 workspace 保持可写、项目 `.venv` 解析出 CLI。`jiuwenswarm-start` 启动整个服务栈——Web 界面是常规访问方式，命令行为辅：

```bash
hypershell profile init jiuwenswarm
cd /path/to/project && hypershell run --profile jiuwenswarm -- jiuwenswarm-start
```

### Hermes

Hermes 模板通过 `agent_root = "~/.hermes"` 惯例绑定 agent 的服务与配置树：

```bash
hypershell profile init hermes
cd /path/to/project && hypershell run --profile hermes -- hermes ...
```

个性化副本以同名遮蔽内置模板；`profile list` 可见两者来源。

**罩住的是 Agent 本体，不只是它的 CLI。** Agent CLI 往往是瘦客户端：工具执行经 agent 根目录内的 unix socket 委托给常驻的非沙箱网关——这条通道文件系统授权关不上（socket 就在授权目录里）。内置模板关闭了它：`[syscalls] allow_from_default = ["setsid"]` 允许 CLI 在无宿主网关持有 socket 时自起网关子进程，连同模型循环与全部工具执行一起落入沙箱。跑沙箱期间停掉宿主网关（systemd 用户服务即 `systemctl --user stop hermes-gateway`，跑完再启动），沙箱内直接复用系统已装的 agent 环境，零额外自举。无需停机窗口的私有 home 变体作为注释选项保留在模板头部。端到端已验证：授权之外的 `write_file` 以 EROFS 失败。完整证据链见[智能体委托链](docs/agent-delegation.md)。

### 沙箱保证的边界

沙箱内 agent 服务树与任务 workspace 是仅有的可写区域：其余文件系统只读或不可见、进程为私有视图、资源限额生效。捕获输出的 CLI 适用于非交互场景（`--version`、`serve`）；交互式 TUI 不在范围内。内置 Hermes 模板仍继承宿主网络；需要域名/CIDR/端口/HTTP 白名单时可改选 Linux 受管代理策略。若沙箱内 agent CLI 与其 gateway/worker 使用本地 Unix socket 通信，可设置 `network.unix_socket_clients = "allow"`，默认仍为 `deny`；IPC 两端必须位于同一 sandbox netns。模板启用的能力与验证边界见 `profiles/hermes.toml` 头部配方与[网络策略](docs/network.md)。其他 agent 可从 `profile init NAME --from hermes --agent-root /path/to/agent` 起步再调整授权。

## 平台执行细节

Policy v1 和控制面跨平台共享，每个平台打包独立的本机后端。Linux Process 是普通用户执行主线，Landlock 可用时作为增强层。macOS 提供 Seatbelt 探测和能力报告，遇到当前 v1 声明要求的私有 namespace 等能力缺口时拒绝启动。详见[策略](docs/policy.md)。

Linux 的默认资源模式使用委托的 cgroup v2。部署方通过外层 cgroup 执行限额时，可选择[外层资源管理](docs/resources.md#资源管理模式)。只读授权受 [Linux 文件系统校验](docs/filesystem.md#namespace-文件系统视图)约束，目录中的子挂载也会接受检查。

可选的 profile `[exec_rules]` 在准备任务沙箱前检查提交的命令参数，三平台使用同一规则引擎。拒绝规则优先；未配置时保留原行为，默认模板允许未匹配的命令。配置、示例与覆盖范围见[命令规则](docs/policy.md#命令权限)。

当 profile 设置 `audit.enabled = true` 时，`run` 和 `check` 每次调用都会在独立目录中写入 `hypershell_log.jsonl`，也可用 `--audit-log PATH` 指定其他文件。在 Linux 上，若同时设置 `audit.record_denied = true`，`run` 还会尝试将指定系统调用的拒绝明细写入同一文件，标记为 `category=diagnostic`。默认路径和 `check --probe-only` 的行为见[审计日志](docs/audit.md)。

Windows 默认离线，`windows-network-proxy` 使用 HTTPS 白名单，`windows-network-host` 开放宿主网络。详见[网络边界](docs/network.md)。

Windows 后端把共享策略映射到 MXC：文件系统授权与拒绝变为容器路径规则，超时、取消、断连与前台退出的清理经 Job Object 强制执行。MXC 能力预先探测，宿主无法满足的要求——例如无原生 deny-path 支持时的 `filesystem.deny`——直接拒绝而非放宽。该后端接入 CLI、`serve --stdio` 与 Python SDK；因 MXC SDK 是 git 依赖而独立成 cargo workspace（`crates/hypershell-backend-windows`），Windows 侧构建与验收（含 `win_amd64` wheel）见 [Windows 验收](tests/windows/README.md)。

## Python SDK

使用 `python tools/build_release.py --artifacts rpm deb wheel` 选择构建交付包。Linux 上先安装匹配版本的 RPM 或 DEB，再运行 SDK 示例。Ubuntu 24.04 默认策略阻止 user namespace 时，由管理员安装可选的 AppArmor 配套包。见[打包、安装与验收](docs/deployment.md#packaging-and-verification)。

安装 Python SDK 并运行最小沙箱：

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
    print(result.exit_code, result.stdout)   # result.stdout 为 bytes
```

macOS 的 SDK wheel 内嵌 runtime。默认模板允许子进程，运行时按设计无法确认
后代全部回收（[macOS 支持缺项](docs/macos-support-gaps.md)）；派生一份禁止
子进程的模板副本，即可获得可确认的首次运行：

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

完整 API 和分阶段支持见 [Python SDK](docs/python-sdk.md)。

## 从源码构建

前置条件：稳定版 Rust（>= 1.85）、原生 C 工具链、`musl-tools`（在 x86_64 上交叉构建 aarch64 时还需 `gcc-aarch64-linux-gnu` 并设置 `CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc`）、Git，以及用于 SDK 的 Python 3.11+。

构建并运行 CLI（以 ARM64 Linux 为例）：

```bash
umask 0022
rustup target add aarch64-unknown-linux-musl
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell policy check python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run /bin/sh -c 'echo hello'
```

x86_64、macOS、离线构建、系统依赖、权限检查与可选的 Lima/QEMU 见[部署准备](docs/deployment.md)。若 `check` 提示 cgroup 委托不可用，见 [cgroup 委托](docs/cgroup-delegate.md)。Windows 后端的构建与验收见 [Windows 验收](tests/windows/README.md)。

## 文档

- [CLI](docs/cli.md)、[Python SDK](docs/python-sdk.md)、[协议](docs/protocol.md)、[策略](docs/policy.md)
- [安全与漏洞报告](SECURITY.md)、[隔离机制](docs/enforcement.md)、[生命周期](docs/lifecycle.md)
- [文件系统](docs/filesystem.md)、[网络](docs/network.md)、[PTY](docs/pty.md)、[审计](docs/audit.md)、[learn](docs/learn.md)
- [智能体委托链](docs/agent-delegation.md)、[cgroup 委托](docs/cgroup-delegate.md)、[Zygote 模板](docs/zygote-template.md)、[架构](docs/architecture.md)
- [部署与打包](docs/deployment.md)、[贡献指南](CONTRIBUTING.md)、[变更记录](CHANGELOG.md)

Hypershell 使用 [Apache-2.0](LICENSE) 许可。第三方组件保留各自许可。
