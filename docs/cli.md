# Hypershell CLI

## 检查配置和本机能力

以下示例使用 Linux 内置的 `python-code`。在 macOS 上，可将示例中的 `python-code` 换成 `macos-tool-execution`。其他 Profile 名称可用 `hypershell profile list` 查看。

```bash
work="$(mktemp -d)"
hypershell policy check python-code --json
hypershell check --probe-only --json
hypershell policy explain python-code --workspace "$work" --json
hypershell backend capabilities --profile python-code --workspace "$work" --json
```

以下检查均不执行载荷。

| 目的 | 命令 | 检查内容 |
|---|---|---|
| 校验配置 | `policy check`、`profile validate` | 只校验策略声明，不尝试在本机准备执行计划 |
| 探测本机能力 | `check --probe-only` | 报告本机后端和机制能力，不检查指定 Profile |
| 预检指定 Profile | `policy explain`、`policy inspect`、`backend capabilities --profile`、`check --profile` | 尝试准备执行计划，显式释放准备资源，并报告是否生成有效策略摘要 |

`policy check` 和 `profile validate` 提示 `devices_default = "all"` 请求的 Linux 宿主设备透传。执行预检将实际准备的设备视图和遮盖记入准备报告。各类摘要的含义见[检查与标识](policy.md#检查与标识)。

`profile list` 列出内置和用户 registry Profile。同名时优先使用用户副本。可用 `profile init NAME` 创建内置模板的同名副本，用 `profile show NAME` 查看原始 TOML。

`profile init NAME --from NAME_OR_PATH [--workspace ABSOLUTE_PATH] [--agent-root ABSOLUTE_PATH]` 创建完整 v1 文件。`--agent-root` 把模板的 `${AGENT_ROOT}` 占位符（agent 服务与配置树）钉成字面路径，省略时若模板的 `metadata.agent_root`（如 hermes 的 `~/.hermes`）指向已存在的目录则按其绑定；`--workspace` 把任务目录 `${WORKSPACE}` 也钉死，否则它在运行时绑定（默认为启动目录）。均不可用时保持占位符并打印说明。

## 运行命令

```bash
hypershell run --profile python-code --workspace "$work" -- /bin/echo hello
hypershell run /bin/echo hello
hypershell run --profile ./my-policy.toml --workspace "$work" \
  --timeout-ms 2000 --max-output-bytes 65536 -- python3 task.py
```

`run` 和 `check` 省略 `--workspace` 时默认绑定当前目录，显式传入则使用显式值；两种来源走相同的属主与路径校验，不可信或与授权冲突的默认目录同样拒绝执行。选择器接受内置名称、用户 registry 名称或显式文件路径。载荷 argv 从第一个既非选项也非选项值的 token 开始，其后的所有 token 原样传给载荷（含 `-` 开头的参数）；载荷程序本身以 `-` 开头或需要明确分界时使用 `--`，`--` 后的 argv 保留原始字节。未知的 `-` 开头 token 仍是用法错误，不会被静默当成载荷。`--stdin` 把 CLI 自身标准输入读至 EOF 作为载荷 stdin（上限 1 MiB，超出则失败而非截断），默认不透传；SDK 侧 `Sandbox.run(stdin=...)` 语义相同。Windows Legacy 默认按流交付 stdout 和 stderr。CLI 诊断写入 stderr，调用方通过退出码判断执行结果，自行解析应用的就绪消息。stdin 结束只表示输入结束，不会取消作业。 `--cwd` 支持绝对路径或可信变量表达式，由最终视图和任务实际身份校验。 `--drop-capability` 与 `--deny-syscall` 可重复传入。 `--restrictions` 接受 Job 局部收紧 JSON，支持 `filesystem`、`capability_drop` 与 `additional_deny`。`filesystem` 也可以携带 `add_read_only`、`add_read_write`，追加调用方已经批准的授权（见 [任务扩展](policy.md#任务扩展)），CLI 不会询问。启用审计时记录 `ExpansionApplied`。

Windows MXC 和显式安装的 Windows Legacy 在标准输入、标准输出和标准错误均连接到终端且未指定 `--stdin` 时，为载荷分配独立 ConPTY。交互式 shell 和 TUI 可直接使用 `hypershell run --profile PROFILE --workspace PATH -- CMD [ARG...]`，键盘输入、实时终端输出和窗口尺寸变化在宿主与沙箱之间转发。PTY 合并载荷的 stdout 和 stderr，在 stdout 限额及任务总输出限额内计量。重定向标准流或指定 `--stdin` 时使用普通管道模式。Legacy 的安装及 Coding Agent 配置见 [Windows Legacy](windows-legacy.md#interactive-terminal)。


Linux、Windows 和 macOS 上，`--timeout-ms N` 为本次任务设置正整数毫秒时限。策略设有时限时，`N` 不得超过该上限。使用 [`wall_time = "unlimited"`](resources.md#运行时长与常驻-agent) 且省略此选项时，任务没有执行截止时间。

配置了 [命令权限](policy.md#命令权限) 时，`run` 在准备本次任务的沙箱前判定载荷参数。拒绝返回 126，诊断和已启用的审计记录命中的规则位置或默认拒绝原因。直接执行 `check --profile`、`policy explain` 和 `profile validate` 仍可检查该 profile。

Linux 的 `filesystem.deny` 拒绝已存在的目录及其子树。准备时缺失的目标会跳过，`run` 把警告写到 stderr。详见 [目录拒绝规则](policy.md#目录拒绝规则)。Linux 的设备视图准备警告也会出现在运行报告中，实际安装后的设备警告可在 `run` 的 stderr 查看。

使用 `windows.mxc` 时，可将 `{"filesystem":{"deny":["C:/work/**/*.pem"]}}` 作为 `--restrictions` 的 JSON 参数，拒绝本次任务准备时匹配的文件和目录。任务级规则须填写本地盘符绝对路径。`read_only` 和 `read_write` 不支持 glob。详见 [Windows glob 拒绝规则](policy.md#windows-glob-拒绝规则)。

Linux 直接启动带 shebang 的脚本时，脚本应使用精确文件授权，并位于沙箱私有路径骨架上。若某个父目录同时通过目录授权暴露，脚本路径的目录项仍可能由宿主修改，直接启动会返回 `ScriptPath` 阶段错误和退出码 126。对工作区中的脚本，也可在任务命令中显式选择解释器，例如 `/usr/bin/bash ./task.sh`；或在策略中声明 `execution.script_launch = "interpret"`，使脚本按其 shebang 解释器启动（详见 [策略文档](policy.md)）。

Linux 普通用户需要可用的 namespace、NNP 和 seccomp。默认资源模式使用 cgroup v2 用户委托。Linux 捕获的 stdout 和 stderr 默认共享 16 MiB 的合计预算，`--max-output-bytes N` 为本次运行指定合计字节数。相应的单路策略上限同时执行。CLI 在任务回收后回放捕获内容。 [资源管理模式](resources.md#资源管理模式) · [捕获输出预算](resources.md#捕获输出预算)

使用 `windows.legacy` 时，`run` 实时转发 stdout 和 stderr，输出字节数按任务累计。`wall_time = "unlimited"` 仅取消运行时限，Profile 中配置的输出上限仍然生效。超出任一输出上限时，任务以 `output_limit` 终止，CLI 返回 125。

对于需要持续输出的长期运行任务，可在自定义 `windows.legacy` Profile 的 `[resources]` 中将 `stdout_max` 或 `stderr_max` 设为 `"unlimited"`，取消对应的单路上限。即使两项都设为 `"unlimited"`，显式传入的 `--max-output-bytes N` 仍限制两路合计字节数。

`run` 将载荷的非零退出码或运行终止原因写到 stderr。`run` 和 `check` 按 profile 的 `audit.enabled` 将基础事件和适用的拒绝明细写入同一份 `hypershell_log.jsonl`，同一次运行共享序号。可用 `--audit-log PATH` 替代[默认路径](audit.md#默认目录)，关闭总开关时不写文件。`check --probe-only` 仅在传入路径时记录。普通日志存储故障时尽力向 stderr 输出，保留业务退出码。

> **Linux 拒绝审计可能影响任务运行。** 使用 `run` 且 profile 启用 `audit.enabled` 和 `audit.record_denied` 时，HyperShell 默认尝试启用 Seccomp Notify。命中指定拒绝规则的线程需等待 HyperShell 应答。监听线程异常退出或有请求持续等待且监听器无进展时，HyperShell 会终止并回收当前任务。若要保留主审计并由内核直接拒绝，启动时加 `--no-seccomp-notify`。详见[适用规则和故障处理](audit.md#linux-运行时拒绝审计)。

| 情况 | 退出码 |
|---|---|
| 载荷正常退出 | 原退出码 |
| 信号终止 | 128 + 信号编号 |
| 任务超过策略 `wall_time` 或单次 `--timeout-ms` 时限 | 124 |
| 运行基础设施、输出预算或回收错误，含 [Windows Legacy 工作区排队超时](windows-legacy.md#workspace-admission) | 125 |
| 策略拒绝（含 Job 时限超过策略上限）、后端不支持或执行权限拒绝 | 126 |
| 命令不存在 | 127 |
| CLI 参数错误 | 2 |

`serve --stdio` 提供 SDK 使用的 [proto=3 服务](protocol.md)。凭据解析默认关闭。仅受信宿主可在启动 `serve` 时指定 [`--credential-endpoint ENDPOINT`](protocol.md#credential_refv1)。省略时不声明该能力，地址格式错误时启动失败。

`learn` 在 Linux 从可信命令生成完整的人工审阅草稿，见 [learn](learn.md)。

### Windows 可执行文件查找

在 Windows MXC 上，`run -- powershell.exe ...` 这类裸命令按 Win32 的原生顺序查找入口程序。搜索范围包括启动器继承的 `PATH`，因此同一个裸命令在终端和服务中可能得到不同结果。Profile 的 `identity.environment.PATH` 随任务环境传给目标进程，供任务启动后的命令查找使用。 [Win32 搜索规则](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)

Windows Legacy 由客户端解析入口程序。非绝对路径先按工作区查找同名文件，再按启动器的 `PATH` 查找。程序名没有扩展名时，也在每个 `PATH` 目录中尝试 `.exe` 后缀。服务端校验解析出的本地映像，再以受限 Worker 身份启动。子进程使用服务构建的任务 `PATH`。

需要稳定启动同一个可执行文件时，传入它的绝对路径。下例使用系统自带的 Windows PowerShell 5.1 和一个已存在的本地盘工作区 `C:\work`。

```powershell
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
hypershell run --profile windows-tool-execution --workspace 'C:\work' -- $powershell -NoProfile -NonInteractive -Command 'Get-ChildItem'
```

## Windows 网络 profile

`hypershell profile init windows-network-proxy` 导出仅允许 example.com HTTPS 透传的模板。部署前修改 hosts 和 ports。`windows-network-host` 开放宿主网络。默认的 `windows-tool-execution` 保持离线。


## 每次调用的资源限额

例如 `hypershell run --max-memory-bytes 536870912 --max-cpu-percent 1 --max-processes 32 -- echo ok`。内存为正整数字节，CPU 为整机的 1–100%，进程数为 1–4294967294，默认分别为 2 GiB、50%、128。平台差异和配置上限见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
