# Policy v1

每次运行选择一份可信 TOML 或完整内置 Profile。配置使用 `version = 1`。必需章节及适用字段均显式填写，包含延期执行的章节。`[network]` 可以省略。将 `network` 列为 `runtime.required_controls` 时，必须显式声明该表。

可从 [默认 Linux profile](../profiles/default.toml) 或 [Python 工作负载示例](../profiles/python-code.toml) 开始，也可以用 `hypershell profile init my-agent` 生成用户 Profile。修改后，参照[检查与标识](#检查与标识)校验 `my-agent`。

| 章节 | 当前 Linux 行为 |
|---|---|
| `version`、`metadata` | 严格校验、展示及声明摘要。显式填写名称、描述、标签、所有者 |
| `exec_rules` | 可省略。对提交的命令参数做沙箱准备前的准入检查，三平台共用 |
| `runtime` | 校验后端名称、候选顺序、最低隔离边界和必需控制。后端不足时拒绝执行 |
| `identity` | `unprivileged` 要求非 root 身份。`dedicated_user` 指定身份，跨 UID/GID 需要实际凭证和映射权限。`inherit` 使用调用方身份。初始环境、工作目录和 `umask` 逐任务应用 |
| `filesystem` | 默认拒绝访问未被授权覆盖的宿主路径。通过任务私有 mount namespace 安装 `read_only`、`read_write` 和存在的 `read_only_if_exists` 授权。显式 `deny` 优先，覆盖目标目录及其子树，适用于可写父目录下的嵌套路径。设备通过独立的设备视图授权 |
| `isolation` | 分别选择进程、IPC 和主机名视图的 `private` 或 `inherit`。私有主机名视图可以设置 `hostname` |
| `network.ingress_default` | 可省略，默认 `deny`。`allow` 在 Linux 上发布宿主回环 TCP 端口，需要私有 PID 命名空间。Windows MXC 允许私有网络入站，代理模式必须显式允许。Windows Legacy 仅允许本机 `127.0.0.1` 通过 TCP 连接入口程序的 `127.0.0.1` 任意端口，出站策略独立。其他后端及 `auto` 拒绝 `allow`。详见[网络策略](network.md)。 |
| `network` | 可省略。省略时继承启动器的网络，不安装网络过滤规则。Linux 显式离线策略通过私有 network namespace 和 seccomp 执行；非离线白名单通过 host 侧 Hypershell 网关、受信 bridge 和 HTTP/HTTPS 代理环境执行域名、CIDR、端口及 HTTP 方法/路径控制。Windows MXC 默认 profile 离线，省略网络声明时开放宿主网络，非空白名单使用 PSEC 与共享网关的任务专用端口。透传要求全部为 `l4` 且 HTTP 规则为空。只有 linux.process 可选 mitmdump 或允许 Unix socket 客户端，其他后端要求 `proxy_backend = "rust"`、`unix_socket_clients = "deny"`。macOS 公共出站白名单仍未实现 |
| `capabilities.linux` | 声明 `drop`、`add`，应用 Job 额外 drop。实际任务 user namespace 能落实最终集合时，P/E/I/A/B 五组收敛至本次目标 |
| `syscalls` | Linux 执行 `agent-default`、`code-execution`，支持附加拒绝与 `errno`、`kill_process` 动作。非交互任务默认拒绝 `setsid` 和 `setpgid`。使用 `allow_from_default` 分别授权，其他限制继续生效。 |
| `resources` | Linux 执行 CPU、内存、swap、PID、FD、墙钟与输出限额。磁盘配额延期，整组列为必需控制时拒绝执行 |
| `execution`、`workspace`、`secrets`、`updates` | 严格解析与静态校验。列入必需控制的延期域导致执行拒绝 |
| `audit` | CLI 记录主日志和拒绝明细。列为必需控制时仍拒绝执行 |
| `backend.microvm` | 可省略。目前仅做声明校验 |
| `backend.macos` | 可省略。用于 `runtime.backend = "macos.seatbelt"` 的后端专用配置 |

Linux 固定核验 NNP。默认资源模式使用 cgroup 委托执行硬限额并回收任务。显式选择外层资源模式时，部署方管理 cgroup 限额。Job 可缩短策略墙钟上限，并设置两路输出的合计预算。各字段约束见 [Linux 资源限额](resources.md)。syscall 预设 `strict`、`custom` 和非空 `notify` 通过相应的声明校验后仍会拒绝执行。

`dedicated_user` 的目标 UID/GID 发生变化时，可信子进程清空补充组，然后设置目标主 GID 和 UID。调用者需自行提供实际权限。任务启动后，Linux syscall 规则默认拒绝再次修改身份和补充组。可信 profile 可对受支持的调用显式声明例外，内核仍检查身份和能力。能力报告列出起始集合、基线、Job 移除和最终目标，执行结果记录启动前核验通过的能力集合。

## 跨平台运行时限

Linux、Windows 和 macOS 的 `[resources]` 都要求 `wall_time` 为正整数时长或 `"unlimited"`。`"0s"` 等零值无效。`"unlimited"` 取消策略时限，仍允许为单次 Job 设置超时。有限时长下，超过策略上限的 Job 超时会在启动前被拒绝。详见[运行时长与常驻 Agent](resources.md#运行时长与常驻-agent)。

## Linux 配置速查

显式设置 `resources.mode`、`syscalls.allow_from_default` 或 `syscalls.sockets` 时，`runtime.backend` 须为 `"linux.process"`。

| 配置项 | 支持的值 | 省略时 |
|---|---|---|
| [`resources.mode`](resources.md#资源管理模式) | `"required"`、`"external"` | `"required"` |
| [`resources.wall_time`](resources.md#运行时长与常驻-agent) | 两种模式均遵循跨平台运行时限规则 | 必填 |
| [`syscalls.allow_from_default`](linux-seccomp.md#系统调用例外) | 支持的 syscall 名称数组 | `[]` |
| [`syscalls.sockets.allowed_families`](linux-seccomp.md#socket-创建限制) | `"unix"`、`"inet"`、`"inet6"`、`"netlink"` 的数组。空数组拒绝全部地址族 | 不增加地址族限制 |
| `syscalls.sockets.deny_inet_raw` | `true`、`false` | `false` |
| `syscalls.sockets.deny_legacy_inet_packet` | `true`、`false` | `false` |

### 审计配置

Linux profile 必须显式填写 `[audit]` 的六个布尔字段（`true` 或 `false`）。缺项会导致校验失败，不会自动沿用内置模板的值。

| 配置项 | 作用 |
|---|---|
| `audit.enabled` | 控制加载 profile 的 `run` 和 `check` 是否记录主日志。关闭时即使传入 `--audit-log` 也不写文件。开启时优先使用指定路径，未指定则使用[默认目录](audit.md#默认目录) |
| `audit.record_allowed` | 控制受管代理是否记录放行的请求，不开启代理 |
| `audit.record_denied` | 审计开启时，控制结构化入口拒绝详情和 Linux 运行时拒绝明细。关闭后仍保留主日志和入口错误 |
| `audit.record_process_events` | 当前不单独控制 CLI 的进程生命周期事件 |
| `audit.record_network_events` | 当前不单独控制 CLI 的网络事件 |
| `audit.redact_secrets` | 控制主日志、拒绝明细及降级输出中带有凭据标记的值是否替换为 `***` |

Linux `run` 在 `enabled` 和 `record_denied` 均为 `true` 时，默认尝试启用 Seccomp Notify，将[指定系统调用的拒绝明细](audit.md#linux-运行时拒绝审计)与基础事件写入同一文件（默认 `hypershell_log.jsonl`）。两类记录[一起轮转和清理](audit.md#轮转与对账)。

> **任务中断风险**
>
> 启用 Seccomp Notify 后，若监听线程异常退出，或有请求等待应答且监听线程约 250 毫秒没有进展，HyperShell 会终止并回收当前任务。
>
> 内核不支持完整的信号保护时，定时信号可能打断等待，程序收到的错误码可能从 `EPERM` 变为 `EINTR`，操作仍被阻止。
>
> 如需保留主审计并由内核直接拒绝调用，启动时加 `--no-seccomp-notify`。此时不记录这些调用的拒绝明细。

## 命令权限

Linux、macOS 和 Windows 的内置默认 profile 都包含 `[exec_rules]`。默认动作为 `allow`。各平台的默认模板会拒绝直接提交的 `git reset --hard`、`git clean -fdx`、`git stash drop` 和 `git stash clear`。默认规则还覆盖 Git credential 操作和 terraform、terragrunt、pulumi、cdk 的 destroy 子命令。Windows 的 MXC 和 Legacy 模板还会拒绝 `cmd /c echo hi`。文件系统和进程隔离照常生效。可用 `hypershell profile show default` 查看模板，或用 `hypershell profile init my-agent` 创建可编辑的副本。

`[exec_rules]` 检查通过 CLI `run` 或 IPC `job.run` 提交的外层 `argv`。`[execution]` 继续配置任务的启动和运行选项。`allowlist` 和 `denylist` 里的每条规则是 TOML 字符串数组，程序名和各个参数分别占一个元素。Claude Code 的 `Bash(git push *)` 规则在 HyperShell 中写作 `["git", "push", "*"]`。

下面的配置可以替换模板中的 `[exec_rules]`，将 `git status` 和 `git diff` 的参数模式列为允许规则。

```toml
[exec_rules]
default = "deny"
allowlist = [["git", "status", "*"], ["git", "diff", "*"]]
denylist = [["git", "push", "*"]]
```

- 省略整张表时沿用原有沙箱行为。添加表后必须设置 `default`，取值为 `"allow"` 或 `"deny"`。省略的 `allowlist` 和 `denylist` 均视为空列表。
- 规则匹配完整参数序列。普通字符串匹配一个参数，独立的 `"*"` 匹配零个或多个连续参数。任一 `denylist` 命中即拒绝，其次匹配 `allowlist`，都未命中则使用 `default`。因此 `default = "allow"` 适合只禁止指定命令，`default = "deny"` 适合只允许指定命令。
- 规则检查直接提交的 `argv`，不做 `PATH` 解析、别名展开或 Git 全局选项归一化。`denylist` 的首项为裸文件名时，在所有平台也会按本机路径规则匹配提交路径的最后一个文件名。首项包含路径时仍匹配整个程序参数。`allowlist` 始终按原有规则比较整个程序参数。Windows 的拒绝规则忽略程序参数的 ASCII 大小写，其余参数保持逐字比较。
- 裸文件名拒绝规则的匹配范围扩大了。升级后，原来通过绝对路径启动的命令可能被拦截。如需只拒绝一个安装位置，请在规则首项写明路径。`git` 和 `git.exe` 分别匹配，因此跨平台规则可写成 `denylist = [["git", "reset", "--hard", "*"], ["git.exe", "reset", "--hard", "*"]]`。

> **配置提示：`default` 决定未命中名单时的动作，允许规则不能覆盖拒绝规则。**
>
> 以 `allowlist = [["cp", "*"]]`、`denylist = [["rm", "*"]]` 为例，仅改变 `default` 时，命令检查结果如下。
>
> | 提交的命令 | 匹配情况 | `default = "allow"` | `default = "deny"` |
> |---|---|---|---|
> | `cp a.txt b.txt` | 命中允许名单 | 通过 | 通过 |
> | `rm a.txt` | 命中拒绝名单 | 拒绝 | 拒绝 |
> | `git status` | 两张名单均未命中 | 通过 | 拒绝 |
>
> - **`default = "allow"` 不会因填写允许名单而变成白名单模式。**
> - **`default = "deny"` 时，允许执行的命令需要命中允许名单。** 如果 `allowlist = []` 或省略该字段，所有受检查的命令都会被拒绝。
> - **更具体的允许规则也不能覆盖拒绝。** 例如 `denylist = [["git", "*"]]` 与 `allowlist = [["git", "status", "*"]]` 同时存在时，`git status` 仍被拒绝。`denylist = [["*"]]` 会拒绝所有受检查的命令。
> - **空名单可以使用，写错的配置不能加载。** `denylist = []` 表示没有拒绝规则；`denylist = [[]]` 包含一条没有任何参数的规则，会报错。`denylist = ["rm", "*"]` 也会报错，正确写法是 `denylist = [["rm", "*"]]`。添加 `[exec_rules]` 后漏写必填的 `default`，同样会报错。
>
> 使用无效配置执行 `hypershell run --profile ...` 时，会在启动目标命令前报错并以退出码 `126` 结束。可先用 `hypershell profile validate NAME_OR_PATH` 定位错误；校验失败同样返回 `126`。通过 `serve --stdio` 注册时，仅本次 `policy.register` 请求失败（`policy_invalid`），服务继续运行。错误配置不会被忽略，也不会自动换成放行策略。

默认配置也列出固定脚本参数，例如 `["bash", "-c", "git clean -fdx"]`。规则不解析 Shell，不会自动检查子进程的参数。额外空格、路径、变量和组合命令都可能使脚本不再匹配。不要依赖这些规则保护已授权写入的文件。

可写授权会检查解析后的路径。默认禁止将文件系统根目录、当前宿主账户的主目录及其祖先整棵授权为可写。仅 Linux 支持下文的[显式根目录授权](#linux-根目录授权)。该授权也覆盖主目录，请单独保护敏感路径。请将工作区和额外写入授权限定在具体子目录。

通过准入检查的命令继续进入沙箱。沙箱内的文件、网络和进程权限由平台后端约束。脚本内容和解释器内部命令由对应程序处理，IPC 的 Python `code`、`path` 和 `call` 继续按 Python 任务处理。接入 Agent 时，由可信宿主选择并绑定 profile，Agent 提交命令和参数。权限规则参与 `document_hash`，后端有效策略摘要继续使用后端约束。

### Linux、macOS 和 Windows 配置示例

下面的示例按参数匹配 `npm run`、`git commit`、最后一个参数为 `main` 的 Git 命令，以及直接调用的复制程序。`--help` 和 `--version` 规则匹配命令中的对应参数，实际行为由程序决定。拒绝名单匹配 `git push`、`rm` 及 Windows 示例中的对应程序名。未匹配的命令由 `default = "deny"` 拒绝。例如 `git push origin main` 同时匹配允许规则和拒绝规则，最终按拒绝规则处理。`["*", "--help", "*"]` 也匹配以 `--help` 结尾的命令，因为末尾的 `"*"` 可以匹配零个参数。

在拒绝名单中，`["git", "push", "*"]` 匹配 `/usr/bin/git push origin main`。`git --no-pager push origin main` 仍因参数顺序不同而不匹配。若添加前置通配符，例如 `["git", "*", "push", "*"]`，它也可能匹配 `git branch push` 等参数序列。

将对应平台的示例替换到完整 profile 的 `[exec_rules]` 表中，然后用 `hypershell profile validate NAME_OR_PATH` 校验配置。示例会替换模板内置的命令规则。

#### Linux 和 macOS

当实际提交的程序名是 `npm`、`git`、`cp` 和 `rm` 时，两平台使用相同写法。Linux 上如果 `npm` 入口是脚本，直接启动仍需满足 [Linux 脚本启动约束](cli.md#运行命令)。

```toml
[exec_rules]
default = "deny"
allowlist = [
  ["npm", "run", "*"],
  ["git", "commit", "*"],
  ["git", "*", "main"],
  ["*", "--version"],
  ["*", "--help", "*"],
  ["cp", "*"],
]
denylist = [
  ["git", "push", "*"],
  ["rm", "*"],
]
```

#### Windows

示例通过 `node.exe` 直接启动 npm 的 CLI 脚本。将示例路径换成实际提交的 `npm-cli.js` 路径，并使用实际提交的程序名或路径。TOML 单引号保留路径中的反斜杠，带空格的完整路径仍是一个参数。沙箱的文件系统策略也要允许访问相应的程序和脚本。

`cp.exe` 和 `rm.exe` 规则适用于直接提交这两个外部工具的情况。PowerShell 的 `cp` 和 `rm` 分别是 `Copy-Item` 和 `Remove-Item` 的别名。通过 PowerShell 运行时，权限规则检查提交的 PowerShell 程序及其参数。

```toml
[exec_rules]
default = "deny"
allowlist = [
  ["node.exe", 'C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js', "run", "*"],
  ["git.exe", "commit", "*"],
  ["git.exe", "*", "main"],
  ["*", "--version"],
  ["*", "--help", "*"],
  ["cp.exe", "*"],
]
denylist = [
  ["git.exe", "push", "*"],
  ["rm.exe", "*"],
]
```

## 隔离视图

`[isolation]` 的三个视图都需显式填写。`private` 要求任务拥有相应的私有视图，`inherit` 沿用启动器所在的对应 namespace。Linux 后端从 `[identity]`、`[filesystem]`、`[network]` 和 `[isolation]` 推导所需 namespace，并按内核支持情况自动附加 Landlock 文件规则。

| 字段 | `private` | `inherit` |
|---|---|---|
| `process_view` | 独立 PID namespace，由任务内的 PID 1 回收子进程 | 沿用启动器的 PID 视图。可选 [只读继承 `/proc`](#只读继承-proc) |
| `ipc_scope` | 独立 IPC namespace，隔离 System V IPC 对象和 POSIX 消息队列 | 沿用启动器的 IPC namespace |
| `hostname_scope` | 独立 UTS namespace，可以设置 `hostname` | 沿用启动器的 UTS namespace |

下例为完整 v1 profile 中的 `[isolation]` 片段。`hostname` 是可选的字面值，只适用于 `hostname_scope = "private"`。主机名最长 64 个 ASCII 字节，点分标签各为 1–63 个字节，允许字母、数字和标签内部的连字符。省略时，新 UTS namespace 继承启动器的初始主机名。指定时，可信子进程在运行载荷前设置主机名，设置失败则拒绝启动。

```toml
[isolation]
process_view = "private"
ipc_scope = "private"
hostname_scope = "private"
hostname = "agent-runner"
```

在完整的可信 profile 中选择 `hostname_scope = "inherit"` 并省略 `hostname`，即可沿用启动器的主机名视图。文件及身份规则继续按所选 profile 应用。网络继承与显式离线配置见 [网络与 Unix socket](network.md)。

### 只读继承 `/proc`

`process_view = "inherit"` 让任务沿用外层 PID namespace 中的进程编号和视图。HyperShell 仍创建独立的用户和挂载 namespace。任务需要通过 `ps` 查询外层进程时，可在 `filesystem.read_only` 中授权 `/proc`。

使用 `resources.mode = "external"` 且继承 PID 视图时，任务清理要求有效授权整个 `/proc` 根目录。仅授权个别 `/proc` 文件不足以满足该组合，准备阶段会拒绝启动。该组合还要求[非交互启动](pty.md#标准输入输出模式)。将下例的隔离和只读授权字段合入现有分组，保留该业务需要的其他字段。用下例整体替换 `[resources]`，同时从 `runtime.required_controls` 移除 `resources`。

```toml
[isolation]
process_view = "inherit"

[filesystem]
read_only = ["/proc", "/usr", "/lib", "/bin", "/etc/ld.so.cache"]


[resources]
mode = "external"
wall_time = "5m"
stdout_max = "1MiB"
stderr_max = "1MiB"
```

运行时核验 `/proc` 对应启动器的 PID namespace，固定来源，保留原有屏蔽挂载并递归设为只读。外层允许公开的进程编号和状态等信息仍可见。读取具体进程文件由内核按访问者和目标进程的权限核验。默认沿用启动器的会话并使用固定进程组。若显式授权会话或进程组变更，任务会使用独立监督进程。部署要求见[任务生命周期](lifecycle.md#准备启动和回收)。

## 任务绑定与收紧

- `${WORKSPACE}`（任务目录）和 `${AGENT_ROOT}`（agent 服务与配置树）来自可信调用方显式传入的绝对目录；CLI 的 `profile init` 会把模板 `${AGENT_ROOT}` 占位符按惯例根目录展开成字面量，`${WORKSPACE}` 也可在 init 时钉死，否则运行时绑定（默认为启动目录）。
- `${SANDBOX_TMP}` 是每个引用它的任务独占目录。授权列表决定该目录在沙箱中可见。策略可显式使用 `TMPDIR` 等环境键。
- Job 通过文件系统授权替换或 deny、capability drop、syscall additional deny 收紧策略，也可用 `add_read_only`、`add_read_write` 追加调用方 Agent 已批准的授权，见 [任务扩展](#任务扩展)。Job env 可以设置普通键，策略显式的固定值受到保护。Job cwd 在最终授权视图中校验。
- `identity.working_directory` 和 Job cwd 支持可信路径变量。应用以用户实际身份验证可达目录和可执行对象。
- Linux 和 macOS 从最终任务环境的 `PATH` 查找裸命令。Windows MXC 使用启动器的原生搜索环境。需要固定 Windows 的入口程序时，传入可执行文件的绝对路径。 [Windows 可执行文件查找](cli.md#windows-可执行文件查找)

Linux 对原生可执行文件使用已核验的文件描述符。带 shebang 的脚本由内核将脚本路径交给解释器。直接启动脚本要求其路径由精确文件授权固定，且所在父目录均由沙箱私有路径骨架提供。授权的共享目录不能保证这个条件，运行会在 `ScriptPath` 阶段拒绝。策略可用 `execution.script_launch = "interpret"` 显式选择信任脚本解释：沙箱读取 shebang，以 fd 核验过的解释器为 argv[0]、脚本作为参数启动——与调用方手写 `/bin/sh SCRIPT` 同构；默认 `refuse` 保持拒绝。

### 任务扩展

Job 的 `restrictions.filesystem` 除了用于收窄的 `read_only`、`read_write` 和 `deny`，还可以携带 `add_read_only` 与 `add_read_write`，为本次调用追加 profile 之外的授权。批准由使用 SDK 的 Agent 负责：询问用户，或交给 Auto-Mode 判断请求是否合理。HyperShell 不设上限，也不会询问，而是按收到的路径修改本次任务的策略。

- 编译顺序：profile 授权 → Job 收窄（`read_only`/`read_write` 替换为子集）→ 追加 `add_*`（权限判定保留 profile 原始只读边界与收窄后的可写授权）→ 记录待恢复的 profile 只读 carve-out 候选 → 解析并过滤 profile 与 Job 的 deny → 对过滤后的最终可写树补回 profile 只读 carve-out（仅检查实际落入可写树的路径，符号链接别名按解析后的目标判断，被 deny 覆盖的路径不检查）→ verify。收窄不会丢掉可写树内的 profile 只读保护，也不能把 profile 只读路径提升为可写；只有显式 `add_read_write` 可以升级。追加在收窄之后进行，收窄列表无需重复列出追加的路径。
- `add_read_write` 可把 profile 只读路径（包括嵌套在追加读写授权内的路径）及其子路径升级为读写，即使同一请求也追加了其父目录。只有在追加前已可写（覆盖它的最深授权为可写）的路径才不重复追加。`add_read_only` 跳过已经可读的路径（包括已存在的 `read_only_if_exists` 授权所覆盖的路径），不会把可写路径降为只读。
- 路径必须存在（即使已被现有授权覆盖或位于 deny 内），使用规范的绝对路径，不接受策略变量，不能是 `/`，Linux 上不能位于 `/dev`。deny 始终优先，完全落在 deny 内的追加授权会被移除。
- Windows 后端（`windows.mxc` 和 `windows.legacy`）拒绝把可写授权（含追加的读写路径）嵌套在最终有效只读路径之下。后端须报告 `filesystem.expansion` 控制项才会接收带追加授权的任务。Linux、macOS Seatbelt 和 Windows MXC 已支持；未报告该控制项的后端（例如 `windows.legacy`）在选择后端时即被拒绝。
- 实际追加的授权记录在 `job.started`、`job.done` 和 `job.info` 的 `expansion` 字段，以及审计事件 `ExpansionApplied` 中。追加的授权会改变 `policy_hash`。

### 路径授权与符号链接

`read_only` 和 `read_write` 中的路径必须存在。`read_only_if_exists` 是可省略的只读路径列表，语法与 `read_only` 相同。准备时仅在声明路径不存在时跳过可选项。已存在的悬空链接、循环、权限错误或不受支持的对象仍会拒绝准备。Job 可收窄普通路径授权，协议字段为 `read_only`、`read_write` 和 `deny`，并可用 `add_read_only`、`add_read_write` 追加授权（见 [任务扩展](#任务扩展)）。Linux 的普通 `read_write`、`deny` 以及 Job 的 `add_read_only`、`add_read_write` 拒绝 `/dev` 及其子路径。可信 profile 可声明符合条件的只读文件和目录，包括 sysfs 和 cgroup 上的对象。设备节点仍通过专用视图授权。展开变量和解析链接时继续核验路径边界。详见 [文件系统后端](filesystem.md#namespace-文件系统视图)。

Linux 允许在授权列表中声明末组件为符号链接的路径。链接的最终目标必须已被 Job 收紧及 `deny` 处理后的独立授权覆盖，匹配以路径组件为单位。`read_write` 链接要求目标具有有效可写授权。默认白名单下，若 `read_only` 链接的目标有可写授权覆盖，或目标目录下存在可写挂载，Linux 在链接路径提供递归只读的挂载视图。目标侧各路径按原有授权访问。已授权目录中的普通链接由内核按任务视图解析。

显式只读的普通单文件还可经过父目录的普通符号链接。Linux 固定解析后的文件并按声明路径提供只读访问。Job 显式收紧只读路径时，解析后的文件仍须有精确的只读授权。详见[只读挂载](filesystem.md#嵌套授权和路径校验)。

内置 Linux profile 将 `/lib64` 声明为可选只读路径。它存在时与其他授权路径使用同样的校验规则，缺失时仍可准备任务。程序自身需要的解释器路径须在任务视图中可达。详见 [文件系统后端](filesystem.md#namespace-文件系统视图)。

### 设备视图

Linux 配置文件必须显式填写 `devices_default` 和 `devices_allow`。没有额外设备时填写 `devices_allow = []`。七份内置 Linux profile 使用 `allow`，这七份 profile 的附加设备列表均为空。

| 模式 | Linux 行为 |
|---|---|
| `deny` | 空列表时不创建 `/dev`。列表非空时，在私有路径骨架中只提供列出的设备 |
| `allow` | 在私有 `/dev` 中提供标准设备，并加入列出的设备 |
| `all` | 提供启动器的设备视图，按 IPC 设置和固定规则安装私有挂载及遮盖。`devices_allow` 必须为空 |

在 `deny` 模式下，可以按需列出 `/dev/shm`、`/dev/fd`、`/dev/stdin`、`/dev/stdout` 和 `/dev/stderr`。Runtime 在任务内创建这些入口。下面的配置提供私有共享内存和 Bash 进程替换，假设任务已具备可用的 `/proc`。

```toml
[filesystem]
devices_default = "deny"
devices_allow = ["/dev/null", "/dev/shm", "/dev/fd"]
```

其他显式设备须使用 `/dev` 下真实字符或块设备的规范绝对路径。准备时检查节点存在性和类型，拒绝符号链接、`/dev/ptmx`、`/dev/pts` 及其子路径。 `allow` 中额外设备不得覆盖 Runtime 生成的路径。与标准设备重复的条目合并为同一设备。已经把 `/dev/null` 等设备放入普通读写列表的配置应将该路径移入 `devices_allow`，或选用提供该设备的模式。

设备视图由可信 profile 决定。Job 的普通路径收紧规则不改变设备视图。macOS Seatbelt profile 可省略这两个字段。旧配置中的 `devices_default = "deny"` 和 `devices_allow = []` 仍可解析，其他设备配置会被拒绝。Seatbelt 设备访问由其文件访问规则控制。Linux 的挂载、共享内存和终端细节见 [Linux 设备视图](filesystem.md#linux-设备视图)。

### Linux 根目录授权

仅在可信 `linux.process` profile 的 `read_write` 中直接写入 `"/"` 才启用。工作区变量不能展开为可写根，Job 也不能追加根授权。下例仅说明字段组合，要求目标已存在。请先阅读[根目录授权范围](filesystem.md#显式授权部署环境根目录)。

```toml
[filesystem]
read_write = ["/", "/opt/app/cache"]
read_only = ["/opt/app", "/etc"]
deny = ["/etc/shadow", "/opt/app/secrets"]
devices_default = "deny"
devices_allow = []
```

此时 `deny` 可以指定普通文件和目录。目标缺失、类型不支持、与根冲突或遮蔽失败都会阻止启动。拒绝的文件呈现为不可读写的空挂载。Job 收窄范围时保留只读保护，可信调用方仍可用 `add_read_write` 为单次任务明确升级普通路径。拒绝规则始终优先。

根目录可写时，如果 `/bin` 是指向 `usr/bin` 的符号链接，仅将 `/usr` 设为只读会保护目标内容。要同时防止任务删除、改名或替换 `/bin`，可配置 `read_only = ["/usr", "/bin"]`。链接仍可正常解析。显式只读链接的目标必须独立获得只读授权，普通文件和目录均可作为目标。`read_only_if_exists` 中已存在的链接适用同一规则。

### 目录拒绝规则

在策略中使用绝对路径或受信任的路径变量，Job 追加规则使用绝对路径。Linux 在准备任务时规范化展开后的绝对路径，并解析符号链接至最终目标。若任务视图通过 grant 直接暴露了同一条显式声明的原路径，该路径也被遮蔽。匹配以路径组件为单位。拒绝 `/workspace/.ssh` 会拒绝该目录及 `/workspace/.ssh/config`，同时保留其他获准路径，例如 `/workspace/.ssh-backup`。

任务私有 mount namespace 遮住授权视图中命中的目录。挂载点自身可能仍可见，但只呈现空挂载的元数据。符号链接由内核解析，指向被遮蔽目录的链接会受该遮蔽约束，指向获准副本的链接仍可使用。副本、硬链接、bind 别名与其他 grant 视图各自按路径判断。策略作者需逐一声明需要遮蔽的目录，或将它们排除在授权范围之外。Linux 无需不可变文件系统，也不会扫描目录查找别名。

Linux 未配置根写授权时仅支持目录级拒绝，准备时发现已存在的目标为非目录会返回不支持。若路径不存在，包括符号链接悬空或某个中间组件为非目录，准备报告会发出警告，CLI `run` 也将警告输出到 stderr。本次任务跳过该项，其声明仍参与 `document_hash`，实际未安装的遮蔽不进入 `policy_hash`。准备时有目录但启动安装无法核验时，任务在载荷执行前失败。

遮蔽固定到启动时核验的目录项。同路径的私有祖先挂载可限制任务内的目录重命名。宿主在另一个命名空间对共享目录树进行重命名、删除或替换可能改变任务视图，Runtime 不追踪这种变化或重新安装遮蔽。

### Windows glob 拒绝规则

仅 `windows.mxc` 的 `filesystem.deny` 支持 glob。Job 追加规则时须使用本地盘符绝对路径，Profile 还可使用受信任的路径变量。`read_only`、`read_only_if_exists` 和 `read_write` 均不接受通配符，包括以路径变量开头的授权。

Windows MXC 和 macOS Seatbelt 的 `filesystem.read_write_files_if_exists` 为工作区内已存在的普通文件声明精确读写授权。目标缺失、为目录或为符号链接时跳过。后端在下发授权前拒绝重解析点路径和存在多个硬链接的目标。默认工具配置将工作区内的 `.git` 作为普通可写目录。任务可以修改配置、写入 hooks 或删除整个仓库元数据。宿主后续执行 Git 时可能自动运行任务写入的 hooks，或通过 config 中的 credential.helper、core.fsmonitor、core.pager 等配置启动宿主进程。这些操作可能使用宿主用户权限，命令准入规则及沙箱内 Git 的隔离设置无法阻止这种延迟执行。对不可信任务，使用一次性工作副本，并在宿主执行 Git 前审查仓库元数据。Windows 仍保护工作区根目录中的 `.agents` 和 `.codex`。

`*` 匹配单个路径组件内的零个或多个字符，`?` 匹配一个字符，独立的 `**` 匹配零层或多层路径组件。方括号按字面匹配。首个含通配符的组件之前的路径按文件系统规则查找，从该组件起按 Windows 序号规则忽略大小写比较。

末尾的 `/**` 匹配零层时，前面的路径必须是目录。例如，`${WORKSPACE}/**/cache/**` 匹配工作区内名为 `cache` 的目录及其所有后代。这些目录之外的同名普通文件不受该规则影响。若要同时拒绝名为 `cache` 的文件和目录，可使用 `${WORKSPACE}/**/cache`。

```toml
[filesystem]
deny = ["${WORKSPACE}/**/*.pem", "${WORKSPACE}/configs/*/secret?.json"]
```

glob 只匹配任务准备时已存在的文件和目录。准备后新建或移入的路径不会自动加入拒绝列表。展开限额、准备报告和安全边界见 [Windows MXC 文件系统](filesystem.md#windows-mxc-文件系统)。

## 检查与标识

以 `hypershell profile init my-agent` 生成的用户 Profile 为例，在任务工作目录中依次执行以下命令。两项检查均不运行载荷。

```bash
hypershell policy check my-agent --json
hypershell policy explain my-agent --workspace "$PWD" --json
```

- `policy check` 只校验声明，报告合法声明的 `document_hash`、活跃绑定和延期域。此时 `policy_hash` 为 `null`。适用的字段建议随诊断返回。声明使用 `devices_default = "all"` 时，检查提示 Linux 宿主设备透传。
- `policy explain` 在本机上下文准备计划并释放资源。准备成功时，`execution` 为 `"prepared"`，并提供 `policy_hash` 和机制报告。准备失败时查看 `preparation_error`。

Linux 报告的 `filesystem_read_only_if_exists` 列出参与授权和因缺失而跳过的可选路径，`filesystem_aliases` 列出已准备的别名、目标、权限和安装方式。设备视图报告列出准备情况及设备警告。

| 标识 | 含义 |
|---|---|
| `document_hash` | 标识归一化的完整声明 |
| `policy_hash` | 标识选定后端、实际规则和任务收紧后的有效约束 |
| `generation` | 控制实例内的成功注册编号 |

同一注册可提交多个独立任务，分别报告准备、安装及回收状态。

具体命令见 [CLI](cli.md)。执行支持边界见本页各节。
