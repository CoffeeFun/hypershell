# JSONL 审计

核心 `audit::{AuditSink, JsonlSink, Context, AuditEvent}` 定义类型化元数据事件。CLI `check`、`check --probe-only` 和 `run` 使用同一格式。控制进程观察准备、安装和回收状态后写出日志。 `serve` 和 Python SDK 通过独立的 [proto=3](protocol.md) 传输任务结果。

## 输出与命令

```bash
# /trusted/logs 是预先存在且载荷不可写的目录。
work="$(mktemp -d)"
hypershell check --profile python-code --workspace "$work" --json --audit-log /trusted/logs/check.jsonl
hypershell check --probe-only --json --audit-log /trusted/logs/probe.jsonl
hypershell run --workspace "$work" --audit-log /trusted/logs/run.jsonl -- /bin/true
```

加载 profile 后，`run` 和 `check` 按下表决定输出。基础事件和拒绝明细共用一个活动文件。下表的主日志指 `category=base` 记录。

| 启动条件 | 主日志 | 入口拒绝的结构化详情 | Linux `run` 拒绝明细 |
|---|---|---|---|
| `enabled=false`，包括指定路径 | 无 | 无 | 无 |
| `enabled=true, record_denied=false` | 有 | 无 | 无 |
| 两项开启且指定 `--no-seccomp-notify` | 有 | 有 | 无 |
| 两项开启 | 有 | 有 | 默认尝试启用，命中后写入同一文件 |

`check` 不启动监听器。`check --probe-only` 不读 profile，仅在指定日志路径时输出探测事件。profile 加载失败时不预建文件。六个开关的适用范围见[审计配置](policy.md#审计配置)。

策略报告中的 `deferred.audit="deferred"` 和 Linux 探测报告中的 `controls.audit="unsupported"` 表示当前无法将审计作为后端强制控制。CLI 仍可按 profile 记录日志。将 `audit` 列入 `runtime.required_controls` 会拒绝执行。

### 默认目录

每次调用在下列目录下独立新建 `run-<进程号>-<时间戳>/hypershell_log.jsonl`。Unix 新目录权限为 0700，文件为 0600，umask 可进一步收紧。

| 运行环境 | 目录 |
|---|---|
| Linux 普通用户 | 绝对路径 `$XDG_STATE_HOME/hypershell/logs`，未设或为相对路径时用 `$HOME/.local/state/hypershell/logs` |
| Linux root | 管理员预建的 `/var/log/hypershell`，不从环境变量选择路径 |
| macOS | `$HOME/Library/Logs/HyperShell` |
| Windows | `%LOCALAPPDATA%\HyperShell\Logs` |

默认目录与载荷可写授权重叠、路径不可信或无法确定时，尝试向 stderr 输出，不在当前工作目录另建日志。

### 显式路径

`--audit-log PATH` 指定完整文件路径。请提前创建受信任、载荷不可写的父目录。参数须在 `--` 前，缺值、空值、重复使用均返回 2。Windows 每次创建新文件，路径须尚未存在。Unix 将记录追加到文件末尾，使用 0600 创建新文件（umask 可进一步收紧），并保留已有文件的权限。Unix 使用 CLOEXEC、NONBLOCK、NOFOLLOW、NOCTTY，fstat 确认常规文件，内部 FD 至少为 3。拒绝末组件 symlink、FIFO、socket、设备、目录，以及与 stdout/stderr 同 inode 的目标。NOFOLLOW 只检查路径末组件。单个调用内记录保持顺序。并发命令应各用独立日志，因为 CLI 没有跨进程记录锁。追加前，调用者负责确保已有内容为以 LF 结尾的有效 JSONL。

## 信封

每行一个 JSON 对象，以 LF 结尾。基础事件最多 64 KiB，拒绝明细最多 4 KiB，均含换行。字段中的换行按 JSON 规则转义。

| 公共字段 | 含义 |
|---|---|
| `schema` | 固定为 `1`。升级读取器时请同时核对 `module` 和事件名 |
| `module` | 来源模块。沙箱用 `sandbox`，公共接口支持 `gateway` 和 `credential` |
| `type` | 日志性质。沙箱全部使用 `audit`，未产生 `alert` |
| `timestamp_ms` | 提交事件时的 Unix 毫秒时间，汇总为生成汇总的时间 |
| `hypershell_pid` | HyperShell 在自身 PID 命名空间内看到的进程号，跨 Pod 可能相同 |
| `hostname` | HyperShell 进程所在环境的主机名，三个模块共用。用于关联查询，不能据此认定 Pod UID 或用户身份 |
| `sequence` | 同一次运行从 1 开始，按写端处理顺序递增，轮转续号。另一次调用追加到同一文件时重新从 1 开始 |
| `event` | 具体事件名 |

| 沙箱字段 | 含义 |
|---|---|
| `category` | `base` 为基础事件，`diagnostic` 为系统调用拒绝明细 |
| `scope` | CLI 使用 `run`、`policy_check`、`probe_only` |
| `profile`、`generation`、`document_hash`、`policy_hash` | 策略来源、注册编号、声明摘要与有效策略摘要。按阶段填充，未取得的值为 null |
| `job_id`、`pid` | 已知任务/子进程身份；未知时为 null |

公共写入入口首次使用时从系统读取并缓存主机名。Unix 使用 `uname` 的 `nodename`，Windows 使用系统 DNS 主机名。载荷的私有主机名和环境变量不参与取值。无需访问 Kubernetes API、读取服务账号文件或增加权限。

仅沙箱 `base` 类的 `ProbeResult` 附带 `system`。同一启动中的其他事件通过 `hostname`、`hypershell_pid` 和时间范围关联。

| `system` 字段 | 含义及来源 |
|---|---|
| `os`、`architecture` | 操作系统和架构，如 `linux`、`x86_64`。Unix 优先取 `uname` 的架构，否则用构建目标 |
| `distribution`、`distribution_version` | Linux 读取当前环境 `/etc/os-release` 的 `NAME`、`VERSION_ID`，打开失败时尝试 `/usr/lib/os-release`。容器中表示镜像的发行版 |
| `kernel_release` | Unix 下 `uname` 返回的运行内核版本。不同容器可共享同一内核 |
| `hypershell_version`、`git_revision` | HyperShell 包版本及 CLI 构建时记录的 Git 版本。工作区有改动时后者带 `-dirty` |

系统信息仅供排查。读取失败时省略对应字段，缺少 Git 信息时省略 `git_revision`。不记录完整的系统文件或环境变量。

不采集载荷的 argv/env/stdin 或捕获输出。记录可能包含策略、能力、cgroup 路径和准备或运行错误的诊断元数据，需按非匿名日志管理。资源记录不包含载荷原始输出。PID 可复用、时钟可调整，排序应使用同一调用中的 sequence，不能把这些字段当作防伪凭证。

## 事件事实

| 事件 | 主要字段与触发条件 |
|---|---|
| `ProbeResult` | `probe` 为本次实际探测报告，`system` 为运行环境信息。此时尚不能确认隔离已安装 |
| `PolicyApplied` | `preparation`、`limits`、编译/安装/执行布尔和可选 `error`。记录准备判定，包括拒绝 |
| `ExpansionApplied` | `entries`：Job 的 `add_read_only`/`add_read_write` 实际追加、且后端准备后仍保留的授权（`mode`、`path`），后端移除的授权（例如被 `windows.mxc` glob 拒绝规则覆盖）不计入。批准由调用方 Agent 负责，这里只记录路径。仅在准备成功且仍有追加授权时于 PolicyApplied 之前记录 |
| `SandboxStarted` | 只有 exec 握手确认后的 started PID 才可产生；`enforcement_installed=true` |
| `ResourceLimit` | `resource`、`limit`、`observed`。本期记录任务超时和捕获输出预算命中；`limit` 报实际命中的约束：流级 `stdout_max`/`stderr_max` 上限或 job 级 `max_output_bytes` 合计，取触发的那一个 |
| `SandboxExited` | `reason`、`exit_code`、`reaped`、`elapsed_ms`；这是 Runtime 终态结果，必须读 reaped 才能确认整个进程树已回收 |

`check` 真实准备并 discard 资源后记录策略结果，`policy_compiled=true`、`execution_policy_compiled` 如实表示是否编译成功；`enforcement_installed=false`、`workload_executed=false`，不会记录 Started/Exited。清理失败也如实保留已完成编译、报告 FailClosed。`--probe-only` 只记录 ProbeResult，不伪造不存在的策略。无效 TOML、策略加载失败或无法获得探测报告时没有足够事实，不保证 PolicyApplied。

启用审计时，`run` 在准备完成或拒绝后提交 ProbeResult 和 PolicyApplied。准备成功后执行任务。确认 exec 成功后提交 SandboxStarted，短命令也会补齐已确认的启动事件。独立写线程处理文件写入，业务主循环继续转发信号、处理 PTY 和等待执行结果。任务结束时先提交适用的资源事件，停止接收新事件，限时排空队列后提交 SandboxExited。回放捕获输出前结束审计收尾，避免慢速输出延长正常写入时的额度锁持有时间。Exited 的 exit_code 为载荷或 Runtime 的结果。CLI 因 SIGINT/SIGTERM 返回 130/143 时，日志保留载荷本身的退出原因。

### 资源单位

| `resource` | `limit` 单位 | `observed` 单位/含义 |
|---|---|---|
| `timeout` | 任务超时以毫秒设置 | 命中证据是 Runtime Timeout 原因 |
| `output` | 合计字节预算 | 已保留的捕获字节，不是丢弃前的实际产出总量 |

记录运行时实际观察到的终止原因，普通信号和策略准备错误各有独立分类。

### 资源归属

使用 [外层资源模式](resources.md#资源管理模式) 时，`PolicyApplied` 的准备报告、`SandboxStarted` 和 SDK 执行详情记录 `resource_setup`。其中 `effective_owner = "external"` 表示配额由外层管理，`outer_limits_verified = false` 表示 HyperShell 未独立核验外层配额。受管模式继续报告任务 cgroup 的安装和回收结果。

## 失败和完整性边界

- 基础事件和明细共用写端。普通创建、写入或刷新失败时，首次告警并尝试把当前整行及后续事件写到 stderr。任务继续，业务输出和退出码沿用原逻辑。显式非法目标仍会拒绝启动，业务 I/O 错误、策略拒绝和监听器故障保持原处理。
- 临时故障至少间隔 1 秒，有新事件才重试。恢复后提示一次，沿用原序号，不回放旧记录。半行、刷新结果不明或目标身份变化时停止使用该文件。本次调用无法确定安全默认路径时不再选址。
- stderr 可能混有载荷错误输出。阻塞、不可用或与 stdout 共用目标时可能丢失降级记录，Windows 不向管道执行阻塞式降级。退出码为 0 不能证明审计完整。取消仍按 SIGINT/SIGTERM 返回 130/143。
- 发生降级时，退出时尝试向 stderr 输出统一的 `audit fallback` 汇总。`records` 为尝试转写的行数，`undelivered` 为其中未成功交付的行数。一行可汇总多次拒绝，核对拒绝次数请按 `data.count` 求和。
- 单行大小包含末尾换行。超限时先尝试省略该行的 `hostname`。探测事件仍过大时去掉 `system`，优先保留原事件。基础事件仍超过 64 KiB 时再省略附加详情。仍超限时，自动选址会告警并跳过该条，序号留下缺口，显式路径保留编码失败处理。

`redact_secrets=true` 时，主日志、明细和降级副本共用编码规则。文本值出现 `password=`、`passwd=`、`token=`、`Cookie:`、`Authorization:` 等标记时，将该值中标记后的内容替换为 `***`，不区分大小写。无标记的字符串可能无法识别。关闭脱敏不增加采集内容。业务自己的 stdout、stderr 和检查报告不经过审计脱敏。

core sink 发生一次失败后即毒化，禁止后续记录接在损坏行后。CLI 目的地硬失败同样停止复用；错误后可能保留不完整末行，或缺少 Started/Exited，消费者须检测。flush 不等于 fsync，没有哈希链、签名、跨进程写锁或崩溃持久性保证。应使用载荷不可写的存储；已有同 uid/host 元数据残留不会因日志而消除。本次不扩展 broker 或 Landlock 审计。

## Linux 运行时拒绝审计

Linux `run` 在 `audit.enabled` 和 `audit.record_denied` 均为 `true` 时默认尝试使用 Seccomp Notify。若内核无法安装带监听器的过滤器，HyperShell 必须成功安装原有过滤器才能启动任务。只关闭 `record_denied` 时，主日志仍记录任务状态和入口错误，`error` 可能包含规则来源及下标，`audit_detail` 不再附加结构化入口拒绝详情。

> **启用前请注意任务中断风险。** Seccomp Notify 是 Linux 的系统调用通知机制。命中下表中指定拒绝规则时，内核暂停发起调用的线程，等待 HyperShell 的 `hs-denials` 监听线程应答 `EPERM`。切换到 Notify 后，监听器交接失败会阻止任务启动。运行中监听线程异常退出，或有待应答请求且约 250 毫秒没有处理进展时，HyperShell 会终止并回收当前任务。250 毫秒是故障检测窗口，任务退出还需要时间。

**定时信号可能改变错误码。** 例如，程序只捕获 `PermissionError` 时，定时信号打断等待可能使它收到 `InterruptedError` 并退出。操作仍被阻止。HyperShell 在安装时探测内核能力，优先同时使用 `RESTART_BEFORE_RECV`（通知被接收前重启被打断的调用）和 `WAIT_KILLABLE_RECV`（接收后等待应答时忽略非致命信号）。仅支持后者或两者都不支持时，程序仍可能收到 `EINTR`。HyperShell 不修改程序的信号处理方式。

启动时加 `--no-seccomp-notify` 可保留主审计和原有内核直接拒绝，但不再生成这些调用的拒绝明细。运行中无法切换。

主日志仍使用上述六类事件。可选的 `audit_detail` 补充入口拒绝来源和规则下标（从零开始）、文件授权摘要、输出超限来源、准备和排队耗时及清理结果。输出限制同时命中多个边界时，来源可为空。若附加字段导致单行超限，优先写原事件。

`SandboxStarted` 和 `SandboxExited` 的 `audit_detail.seccomp_notify` 中，`requested=true` 仅表示启动时未传 `--no-seccomp-notify`。`active=true` 表示监听器已成功启动，不能据此判断明细已落盘。传入该参数时，`requested=false`、`active=false`、`error=null`。仅关闭 `record_denied` 时，`requested=true`、`active=false`、`error="disabled by audit policy"`。

在 `PolicyApplied` 中，`audit_detail.filesystem` 汇总隔离方式、目录授权、别名、屏蔽和缺失路径数量。Landlock 状态和版本见同一事件的 `preparation.details` 中的 `landlock_enabled`、`observed_abi` 和 `enforced_abi`。继承进程视图时，会话信息见 `preparation.details.process_cleanup.session`。

以下操作仅在原过滤器已判定返回 `EPERM` 时才交给监听器。允许规则、其它错误码和终止动作保持原样。

| 类别 | 系统调用 |
|---|---|
| 会话与进程组 | setsid、setpgid |
| 信号 | kill、tkill、tgkill、rt_sigqueueinfo、rt_tgsigqueueinfo、pidfd_send_signal |
| 调度与限制 | sched_setparam、sched_setscheduler、sched_setaffinity、sched_setattr、prlimit64、setpriority、ioprio_set |
| 套接字 | socket、socketpair |

四类 `diagnostic` 事件取代原顶层 `event=decision`。基础事件中的 `PolicyApplied.audit_detail.decision` 保留原义。

| 事件 | 含义 | 计入成功拒绝次数 |
|---|---|---|
| `SyscallDenied` | 内核接受了本次拒绝应答 | `data.count` |
| `SyscallDeniedSummary` | 重复或分组溢出汇总，即使仅重复一次也生成汇总 | `data.count`，不再加 `overflow` |
| `SyscallReplyFailed` | 拒绝应答失败，无法据此确认操作结果 | 0 |
| `SyscallCancelled` | 通知请求已失效 | 0 |

`data` 记录 TID、可取得的 PID 和进程名、入口、系统调用、规则类别、目标参数和应答结果。进程名可能缺失或被进程自行更改。仅 `reply_status=sent` 表示内核接受了拒绝应答，不能由此推断程序如何处理该错误。

`process_name` 是发起方名称，`target_process_name` 是可选的目标程序名。例如 Python 对 Bash 子进程调用 `setpgid` 被拒时，前者可为 `python3`，后者为 `bash`，`target.pid` 仍保留调用方传入的值。

- `setsid`、`setpgid(0, …)` 等按调用语义指向自身时，复用发起方名称。
- 指定正 PID 或 TID 时，监听线程在应答前从调用方的进程视图读取目标可执行文件名，以区分同一 PID 在 `exec` 前后的程序。即使重复记录被归并，每次这类拒绝仍会多一次 `readlink`。名称仅用于诊断，不参与策略判断。
- 目标是进程组、用户、文件描述符或套接字时，省略该字段。读取失败时也省略，不用外层同号 PID 代替。

首次命中立即入队。每 5 秒按线程、可取得的发起方和目标程序名、调用和目标归并，重复项的 `count` 只含新增次数。每个窗口保留 256 组，额外目标只计入 `overflow`，它已包含在 `sent` 和相应的 `count` 中。每次应答后立即计数，即使汇总尚未写入。退出时核对 `sent`、`written`、`unwritten`，另查 `cancelled`、`failed` 和 `error`。拒绝明细与模块事件共用 512 个队列位置，另为基础事件和收尾信号预留 8 个位置，明细单行最多 4 KiB。拒绝明细在写线程中编码和脱敏，基础事件及其他模块的事件在入队前编码和脱敏。写线程统一编号、落盘和轮转。汇总可减少写入量，每次拒绝仍需应答。

### 轮转与对账

- Linux CLI 在下一条完整记录会使文件超过 32 MiB 时先封卷，再新建活动文件。例如 `hypershell_log.1-320.jsonl` 或显式路径 `run.1-320.jsonl`。不覆盖同名卷。读取器先读完旧句柄，再按序号跟读历史卷和当前卷。
- Linux 默认目录下的 `check` 和 `run` 共享 96 MiB 额度。新任务最多预留 16 KiB，余额不足时按可用额度预留。只有下一条完整记录放不下时，才从最旧的、能确认归属且已停止写入的卷开始清理。例如剩余 15,500 字节时，写入 14,486 字节不会为了凑足 16 KiB 而删除历史卷。**基础事件和明细一起清理**，旧格式文件不迁移、不清理。
- 支持扩展属性时，两个命令复用根目录上的 `user.hypershell.audit.free.v1`。同一活动卷扩容时只补足差额，任务结束时尝试归还未用额度，锁被占用时不等待。缓存失效或余额不足时重新核算，已关闭的日志按实际字节数计，仍在写入的日志保留预留额度。
- 不支持扩展属性时，大目录可并发预核算。仅当其他任务的日志都已关闭且根目录标记未变时，当前任务扩容才可复用本次核算结果。扩容和清理仍使用独占锁。
- `run` 的写线程在策略准备期间预核算。默认根目录链接数达到 1,024 时，首条基础事件提交前最多等候预核算 200 ms，完成即继续。显式路径不经过这一步。退出等待上限仍为 100 ms。大量历史目录首次核算时，若负载过高或存储过慢，仍可能超时并降级到 stderr。只采集文件的系统会漏掉这部分事件。
- 显式路径仅管理本次运行，保留当前卷和最多两卷历史。已有内容计入大小，混有启动前数据的卷不自动删除。跨调用复用路径时，首条记录写入前封存的旧卷使用 `run.0-0.jsonl`。序号范围重名时，在扩展名前追加本卷的 inode 号，例如 `run.0-0.12345.jsonl`，仍禁止覆盖。多个运行目录、外部副本和读取器仍持有的文件另计。每次运行宜指定独立目录。
- 外部程序可移走显式路径的已封卷日志，父目录身份不变时跳过缺失卷，不计入 `pruned_bytes`。请勿移走正在写入的文件。`tmpfs size=0` 等不报告块数的文件系统仍遵守容量上限。
- 退出时用 `sent = written + unwritten` 对账。仅按上表两类成功拒绝记录的 `data.count` 求和，不按行数统计。`fallback_written` 是 `unwritten` 中已写到 stderr 的拒绝次数。`SandboxExited` 中的 `rotations` 和 `pruned_bytes` 分别统计本次运行的轮转次数和清理字节数，包含写入这条退出记录触发的轮转和清理。已清理的记录仍计入累计写入量。
- 明细单行超过 4 KiB 时跳过该条，继续处理后续记录。对应拒绝次数计入 `unwritten`，`error` 只保留首次异常。
- 确认当前卷被替换或长度异常时，本次运行停止使用该文件，后续明细尝试写入 stderr。历史卷校验失败时保留文件，不计入已释放额度。
- 退出时最多等待写线程 100 ms。默认目录下，收尾时仅在写入成功且需要复用额外额度时保留共享额度锁，写入失败立即释放。扫描用完等待时间的三分之二时停止核算，尝试将剩余记录写入 stderr。
- 序号在出队后分配，`rejected` 统计入队失败的记录条数，序号连续也可能有队列丢失。`flush_complete=false` 表示尚未确认写线程完成，此时计数可能不完整，不能直接将 `unwritten` 判为丢失。收尾超时或写线程断开时，尽力向 stderr 输出一次摘要。`queued` 为尚未开始的记录数，`unknown` 为已开始但结果未确认的记录数，均不自动重放。文件和 stderr 都不可用时可能看不到汇总。

外层拦截、文件挂载拒绝、未选中的系统调用及网关连接决策均不在该明细的覆盖范围。

## 模块写入接口

CLI 在 `run` 初始化后调用 `audit.writer_for(Module::Gateway)` 或 `audit.writer_for(Module::Credential)`，将返回的 `AuditWriter` 传给对应模块。以下两个示例只用模拟数据。实际模块和实时上报尚未接入，不改变网关已有的交付失败处理。

```rust
use hypershell_core::audit::{AuditWriter, EventType, ModuleEvent, SubmitError};

fn gateway(writer: &AuditWriter) -> Result<(), SubmitError> {
    writer.try_record(ModuleEvent {
        kind: EventType::Audit,
        event: "ConnectionDenied",
        data: &serde_json::json!({"rule": "example", "port": 443}),
    })
}
```

```rust
use hypershell_core::audit::{AuditWriter, EventType, ModuleEvent, SubmitError};

fn credential(writer: &AuditWriter) -> Result<(), SubmitError> {
    writer.try_record(ModuleEvent {
        kind: EventType::Audit,
        event: "CredentialAccess",
        data: &serde_json::json!({"operation": "read", "result": "denied"}),
    })
}
```

仅传 `kind`、`event` 和 JSON 对象 `data`。公共组件补齐来源、格式、时间、进程号和序号，统一脱敏和写入。模块不打开文件，也不传入凭据值。示例将错误交还调用方处理。

| 返回值 | 调用方处理 |
|---|---|
| `Ok(())` | 已入队。持久化和上报均未确认 |
| `Err(SubmitError::Full)` | 记录本次入队失败，不阻塞重试 |
| `Err(SubmitError::Closed)` | 停止使用该句柄，按模块交付失败规则处理 |
| `Err(SubmitError::Invalid)` | 修正事件名或数据。名称为 1 到 128 个 ASCII 字母、数字、点、下划线或短横线，整行须符合大小限制 |

## 受管代理结果

Rust 代理的透传事件以 `method="CONNECT"` 和空 `url_path` 表示隧道。策略拒绝时，`target_ip` 在解析成功后记录解析地址；握手检查失败时记录策略允许的候选地址；成功连接后记录实际对端。允许事件的状态码为 200，受 `audit.record_allowed` 控制。拒绝事件的 `status_code` 为 0，不能用它推断客户端收到的 HTTP 状态。

确认隧道前，策略拒绝返回 403，DNS 解析失败返回 502。发送 200 后若可见 SNI 不匹配、域名目标缺少 SNI 或携带 ECH 扩展（含 GREASE，均记为 `sni_mismatch`）、读取超时（`connection_timeout`）或上游连接失败，代理记录原因并断开，不再发送 HTTP 错误响应。透传无法记录隧道内的请求路径或响应码。


## 每次调用的资源限额

Linux 的 cgroup_limits 和 Windows 的 resource_budget.resources 记录实际限额，参与 policy_hash。内存、CPU 和进程数触限不产生 ResourceLimit 审计事件。见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
