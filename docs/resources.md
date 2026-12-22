# P2 Linux 任务资源限额

CLI、Python `Sandbox` 和单次 `Executor` Worker 使用相同的资源限额规则。默认模式要求完整填写 Policy v1 的 `[resources]`。

## 资源管理模式

| `resources.mode` | 行为 |
|---|---|
| `"required"` 或省略 | HyperShell 通过 systemd 用户委托创建任务专用 cgroup v2，写入并读回配额。需要可用控制器和可写的 `cgroup.kill`。准备或安装失败时拒绝启动。 [cgroup 委托](cgroup-delegate.md) |
| `"external"` | 任务留在外层 cgroup，由部署方管理 CPU、内存、swap 和进程限额。适用于满足其他隔离要求的 cgroup v1 或 v2 环境。使用私有 PID namespace 时由 PID 1 回收。[只读继承 `/proc`](policy.md#只读继承-proc)时，默认按固定进程组回收，若最终策略允许 `setsid` 或 `setpgid`，则改用每个任务独立的[监督进程](lifecycle.md#准备启动和回收)（`task-subreaper`）回收。 |

外层模式必须显式填写 `wall_time`、`stdout_max` 和 `stderr_max`。将 `stdout_max` 或 `stderr_max` 设为 `"0B"` 可以取消对应流的额外预算。Job 限额和 Runtime 捕获安全预算仍适用。`open_files_max` 可选，用于设置每进程 FD 限额。外层模式拒绝填写 CPU、内存、swap、PID 或磁盘配额，`runtime.required_controls` 也不能包含 `resources`。

从默认 profile 启用外层模式时，用下例的 `[resources]` 替换原表。

```toml
[resources]
mode = "external"
open_files_max = 256
wall_time = "5m"
stdout_max = "1MiB"
stderr_max = "1MiB"
```

外层资源归属见[审计记录](audit.md#资源归属)。需要读取指标文件时，可独立使用[只读授权](filesystem.md#namespace-文件系统视图)。

`external` 不核验外层配额是否已安装；cgroup v1/v2 均须由部署方实际启用相应控制器并配置限额。审计中的 `outer_limits_verified=false` 不代表外层没有限制，也不代表已经确认限制有效。

`devices_default = "deny"` 显式选择 `/dev/shm` 时，每个任务获得一个独立的 tmpfs。`external` 模式容量为 64 MiB，`required` 模式取 64 MiB 与 `memory_max` 中较小的值。容量按需使用，不预留内存。同一长驻任务的子进程共用该挂载，业务应及时释放对象。实际使用仍可能触及外层内存上限。

`devices_default = "all"` 按 IPC 或临时目录策略创建私有 `/dev/shm` 时，`external` 不传入内层 `memory_max` 作为 tmpfs 的 `size`。省略 `size` 使用内核默认容量（通常为物理内存的 50%），不是完全无限，也不是 Pod 的内存预算。共享内存的外层内存保护依赖有效的 memory controller 和限额；没有该控制时，不能假定任务受容器级内存上限保护。此行为不意味着所有 `external` 任务都会创建私有 `/dev/shm`。

后端探测的 `details.resource_mode` 表示当前检查采用 `required` 还是 `external`。`cgroup_writable` 始终保留实际探测结果；在 `external` 下，它为 `false` 不构成 cgroup 委派阻断，其他必需隔离能力仍须满足。不带 profile 的原始探测按 `required` 报告，不能代替按 profile 的准备检查。

## 运行时长与常驻 Agent

Linux、Windows 和 macOS 都必须填写 `wall_time`。可用正整数时长（如 `"500ms"`、`"30s"`、`"5m"`、`"24h"`）或小写的 `"unlimited"`。Linux 的 `required`（含省略 `mode`）和 `external` 使用相同的时长规则。升级时请将旧版 Linux 外层模式中的 `wall_time = "0s"` 改为 `wall_time = "unlimited"`。所有零时长均无法通过校验。

使用 `runtime.backend = "auto"` 时也可填写 `wall_time = "unlimited"`。策略仍须通过 `auto` 的其他字段校验，后端选择仍取决于运行环境和策略要求。显式填写 `resources.mode` 需要指定 `runtime.backend = "linux.process"`。预留的 MicroVM 后端暂不支持 `"unlimited"`。

Linux 内置 `agent-base`、`hermes`、`jiuwenswarm` 和 `openclaw` 使用 `"unlimited"`。`default`、`python-code` 和 `linux-network-proxy` 保留 5 分钟上限。已通过 `profile init` 创建的同名用户副本优先生效，升级不会覆盖它们。可用 `hypershell profile show hermes` 查看当前配置。如需常驻运行，只修改现有 `[resources]` 表中的 `wall_time`，保留其他字段。

macOS Seatbelt 内置模板仍为 5 分钟，Windows MXC 和 Legacy 内置模板仍为 120 秒。可以在自定义模板中将 `wall_time` 改为 `"unlimited"`。Windows Legacy 按本次提交的 Profile 执行时长，无需在安装时登记模板。`resources.mode` 仅适用于 Linux。

升级后，Windows MXC 会执行策略声明的有限时长。即使未传 `--timeout-ms`，使用内置模板的任务运行满 120 秒也会因超时返回 124。若请求 `--timeout-ms 180000`，任务会在启动前被拒绝并返回 126。需要运行超过 120 秒时，请使用自定义模板，将 `wall_time` 调大或设为 `"unlimited"`。Windows Legacy 的[工作区排队](windows-legacy.md#workspace-admission)仍有独立的 572 秒上限。

`"unlimited"` 只取消策略对任务总时长的限制。准备报告中的 `resource_budget.wall_time_ms` 为 `null`。调用方仍可通过 CLI 的 `--timeout-ms`、SDK 的 `timeout` 或 `job.run` 的 `timeout_ms` 指定单次任务时限。启动超时、主动取消和任务树回收仍然有效。常驻任务的输出受下文的输出预算约束。

## 字段与执行机制

| 字段 | 执行机制和作用域 |
|---|---|
| `cpu_max` | 每个任务 cgroup 的 `cpu.max`。周期固定为 100,000 微秒，配额为整数百分比乘以 1,000 微秒。100% 表示一个逻辑 CPU 的时间份额。 |
| `memory_max`、`swap_max` | 每个任务 cgroup 的 `memory.max` 和 `memory.swap.max`。正容量须能按内核内存页精确表示。swap 的 `0B` 禁用该任务的 swap。 |
| `pids_max` | 每个任务 cgroup 的 `pids.max`，计入任务进程、线程和该叶子中的隔离辅助进程。创建进程超过上限由内核拒绝。 |
| `open_files_max` | 子进程在执行前设置并读回相等的 soft/hard `RLIMIT_NOFILE`。限制随子进程继承，作用于每个进程可新分配的 FD 编号，现有 FD 仍按启动描述符清理规则处理。 |
| `wall_time` | 从任务获准执行起计量，包含空闲时间。策略设有时限时，Job 超时不得超过该时限。超时后终止并回收任务树。见[运行时长与常驻 Agent](#运行时长与常驻-agent)。 |
| `stdout_max`、`stderr_max` | 两路分别限制捕获字节，同时执行下文的合计预算。任何一个上限超出时报告输出超限并回收。 |
| `disk_max` | 已校验的声明仍为延期。磁盘限额的目标是受管 Workspace 或写时复制层的配额。普通共享授权目录没有任务专用的配额目标。 |

在 `required` 模式下，已有祖先 cgroup 和调用方的权限约束继续适用。宿主委托配置由部署方管理。

## 捕获输出预算

Windows Legacy 和 MXC 的交互式终端可在专用 profile 的 `[resources]` 中将 `stdout_max` 和 `stderr_max` 都设为 `"unlimited"`，取消会话累计输出上限。交互模式通过 ConPTY 转发合并后的输出。调用方仍可通过 `--max-output-bytes` 为单次运行指定合计上限。MXC 的非交互运行仍有合计预算。Legacy 继续允许非交互直出使用无限输出，捕获和回放则需要有限预算。

Linux 捕获的 stdout 和 stderr 默认共享 16 MiB 的合计预算。CLI `run --max-output-bytes N` 用正整数指定本次运行的合计字节数，可以调低或调高该默认值。策略的 `stdout_max` 和 `stderr_max` 仍独立生效。超出任一预算时以 `OutputLimit` 结束任务，CLI 退出码为 125。直接写入业务文件的内容不计入捕获预算。 [CLI 运行命令](cli.md#运行命令)

嵌入 Core 的调用方可通过 Job 的 `max_output_bytes` 设置合计预算。在 Core 中，若策略已声明合计上限，Job 参数只能取相同或更小的值。Python SDK 和 `serve --stdio` 受 [proto=3 请求上限](protocol.md)约束，显式传入的 `max_output_bytes` 最高为 1 MiB。

## 执行报告和验收

在 `required` 模式下，整组 `runtime.required_controls = ["resources"]` 仍会因 `resources.disk_max` 延期而拒绝执行，纯 Schema 校验仍接受该声明。准备报告中的 `cgroup_limits`、`open_files_max`、`resource_budget` 和 `disk_quota` 区分实装目标与延期项。执行结果中的 `resource_limits_installed` 记录任务启动是否已确认。

准备报告的 `open_files_max` 在计划设置进程 FD 限额时为数字。若 `external` 模式省略该限额，字段为 `null`，进程继续受继承的系统限额约束。执行后的 `resource_setup.installed_limits` 仅在确认工作负载启动且计划配置了该项限额时包含 `open_files_max`。

实际启用的策略限额进入 `policy_hash`。`disk_max` 作为完整声明只影响 `document_hash`。任务叶子的最终 OOM 与 PID 限额事件在回收时记录，内存 OOM 终止由实际事件识别。

Linux 资源验收应在控制器可用的普通用户委托会话中运行。检查控制文件回读、PID 限额命中、内存 OOM、FD 限额与清理，以及失败时的任务回收。执行步骤见 [cgroup 委托与限额](cgroup-delegate.md)。


## Per-job memory, CPU and process limits

### 升级时需要注意的行为

- **单核机器的默认 CPU 配额会收紧。** Linux required 模式下，若只有一个在线逻辑 CPU，配置的 `cpu_max = "100%"` 原本允许使用整个核。省略 `max_cpu_percent` 时现在只允许使用半个核。需要沿用原配额时，可显式指定 `max_cpu_percent=100`。
- **子进程被 OOM 终止后，父进程可能一直等待。** Linux 的 `memory.oom.group=0` 允许其他进程继续运行。如果配置为 `wall_time = "unlimited"` 且调用方未设置超时，HyperShell 不会因等待时间过长而结束任务。建议为有完成期限的任务设置 `--timeout-ms`、SDK 的 `timeout` 或协议的 `timeout_ms`。对于必须常驻的任务，监控工作进度，在任务失去响应时通过 `job.kill` 取消。

### 参数和平台差异

每次调用独立设置，适用于整个进程树。三个参数都必须是整数。下表列出协议范围，平台还会检查以下最低要求。越界请求在创建沙箱或获取凭据前被拒绝。

| SDK 和 job.run | run 选项 | 单位与范围 | 默认值 |
|---|---|---|---|
| max_memory_bytes | --max-memory-bytes | 字节，1 到 2⁶⁴−1 | 2 GiB（2147483648） |
| max_cpu_percent | --max-cpu-percent | 整机算力的 1–100% | 50 |
| max_processes | --max-processes | 1 到 4294967294 | 128 |

| | Linux required | Linux external | Windows MXC | Windows Legacy | macOS |
|---|---|---|---|---|---|
| 机制 | 独立 cgroup v2 叶子 | 外层容器 | Job Object | 服务创建 Job Object | 无 |
| 基线 | 配置的 [resources] | 外层容器 | 无 | 无 | 无 |
| 省略 | 配置与默认值取较小者 | 保持原状 | 默认值 | 服务也应用默认值 | 保持原状 |
| 显式设置 | 不得超过配置 | 拒绝，126 | 可超过默认值 | 服务复核范围 | 拒绝，126 |
| 内存计量 | 实际占用，交换空间另计 | — | 已提交内存，包括未访问部分 | 同 MXC | — |
| 内存耗尽 | 内核通常选择占用大的进程终止，其他进程可继续 | — | 后续提交失败，不强制终止 | 同 MXC | — |
| CPU | cpu.max 配额 | — | 整机硬上限 | 同 MXC | — |
| 数量 | pids.max 包括线程，私有 PID 模式另计两个辅助进程；宿主侧托管网络代理不占名额 | — | 只计进程，启动器另留一席 | 只计进程 | — |
| 数量耗尽 | fork/clone 返回 EAGAIN | — | 创建失败 | 创建失败 | — |

Windows 和 Linux required 模式要求内存至少为一个系统页，不足整页的部分向下取整。报告和策略哈希使用取整后的上限。Linux 使用私有 PID 命名空间时，进程上限至少为 3，分别供宿主侧辅助进程、命名空间内的 PID 1 和主命令使用。继承 PID 命名空间时最低为 1。Windows 的最低值也是 1，MXC 另为启动器预留名额。

Linux 配置中的 `cpu_max` 用 100% 表示一个核。调用值乘以整机在线逻辑 CPU 数后再与配置比较，与调用方的 CPU 亲和性无关。例如 16 核机器配置 100% 时，每次最多指定 6（折合 96%，而 7 会达到 112%）。在线逻辑 CPU 超过 100 个时，整机的 1% 已超过一个核，因此单核上限（例如内置配置的 100%）不接受任何显式 CPU 百分比。省略该参数仍可使用配置允许的一个核。swap_max 仍由配置决定。标准设备树的私有 /dev/shm 使用实际内存上限。显式单独授权 /dev/shm 时还受 64 MiB 上限约束。只有主命令因 SIGKILL 退出且观察到 OOM kill 才报告 Oom。

MXC 启动器、启动器缓冲的输入和工作负载共享同一内存上限。预算过小时，即使输入符合大小限制，任务也可能无法启动。CLI 和协议的标准输入上限均为 1 MiB。对于 Python 任务，启动器还要接收长度前缀和序列化的任务数据。内部通道的 10 MiB 上限适用于这些数据与标准输入的总和。

CPU 超限会被节流。进程退出后名额可再次使用。与超时或输出超限不同，达到内存或进程上限本身不会触发 HyperShell 结束整个调用。
