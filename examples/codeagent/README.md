# 宿主 TUI 连接 Legacy 内的 CodeAgent Core

这个启动器把 `codeagent.exe serve` 及其工具进程放在 Windows Legacy 作业内运行。交互式 TUI 留在宿主上，通过现有的 HTTP/SSE 接口连接该 Core。

## 部署

使用可选的 `legacy-dev-trial` 功能构建 HyperShell，然后在受信任的 LocalSystem 会话中安装。同时注册受保护的 `codeagent.exe` 映像和 `windows-legacy-core` 策略：

```powershell
.\tools\windows\legacy-setup.ps1 -Runtime C:\Staging\hypershell.exe `
  -Sha256 <trusted-sha256> -CallerSid <approved-caller-sid> `
  -ProjectParent C:\Projects -PowerShell $shell `
  -CodeAgent 'C:\Program Files\CodeAgent\codeagent.exe' -AgentService
```

注册的 Core 必须放在可写项目目录之外。其文件和父目录需要通过与机器级 Git 相同的受信任属主和 ACL 检查。普通用户拥有的发布目录不适合作为注册映像。匹配的 CLI 和宿主 TUI 放在发布根目录下。启动器默认使用该目录中的 CLI 和 Core。单独的受保护安装使用 `-CorePath`，显式构建的 CLI 使用 `-RuntimePath`。

项目父目录必须与 ProgramData 位于同一卷。预览版目前最多授权 64 个已有对象，因此请使用较小的工作区。

## 运行

下面的分离安装示例需要一个位于已注册项目父目录下、且已经存在的小型工作区。以已注册用户身份，在具备 Windows NetTCPIP 模块的交互式 Windows 终端中运行：

```powershell
$installed = 'C:\Program Files\HyperShellCodeAgent'
& 'D:\release\hypershell\examples\codeagent\start-codeagent.ps1' `
    -Workspace 'C:\Projects\Demo' -ReleaseRoot 'D:\release\codeagent' `
    -CorePath "$installed\codeagent.exe" -RuntimePath "$installed\hypershell.exe"
```

这里注册的 Core 是发布版 Core 的逐字节相同受保护副本。`-ReleaseRoot` 选择原来的 `tui\codeagent-tui.exe`。不要换成缺少服务 profile 的旧捆绑 CLI。退出已测试的发布版时，先清空输入，再快速连续按两次 Ctrl+D。

脚本持有 HyperShell CLI 进程，从私有管道读取一行就绪消息，核对回环端点、载荷 PID 和 Bearer 令牌，然后用 `CODEAGENT_SERVER_URL`、`CODEAGENT_AUTH_TOKEN` 和 `CODEAGENT_SERVER_WORKSPACE` 启动宿主 TUI。它会等待 Legacy 完成工作区准入，排空私有管道，清除残留的常驻、二进制或开发连接变量，并且不会在宿主上再启动一个替代 Core。

CLI 会先在 stderr 报告代理确认的载荷 PID，再在 stdout 输出就绪行。启动器核对这两个 PID，并在状态检查和关闭前确认对外公布的 TCP 监听属于该 PID。关闭启动器连到 CLI 的 stdin 管道即请求取消。TUI 退出后，启动器请求 Core 正常关闭，最多等待 75 秒；超时后再取消。TUI 失败和作业清理失败都会以非零退出码返回。

## 当前产品基线

启动器要求带服务 Bearer 令牌的 `GET /api/v1/status` 返回 HTTP 200，然后以无参数方式启动交互式 TUI。应用准入和产品登录由 TUI 及其 SDK 处理。部分本地构建对 `POST /api/v2/auth/validate` 和 `GET /api/v2/auth/status` 返回 `404 server.route_not_found`。这个响应不能说明用户是否已经登录。

测试启动器时，应检查交互提示和键盘输入。已测试发布版的 `--print` 模式需要登录状态路由，而交互启动不会调用该路由。其他 TUI 版本可能把 `--print` 理解成执行一条提示词。需要账号登录时，应使用提供产品认证路由的发行版单独测试。

服务 profile 使用临时的工作进程主目录。启动时，代理把已注册调用方的 `.cac\settings.json` 复制到该主目录，使 Core 能读取现有模型配置。作业结束时删除这份副本，因此会话中的修改不会写回。代理只允许已注册 Core 向该文件中写明的 HTTPS 模型端点发起出站 TCP。宿主回环访问仍限制在已核对的服务端口。本地调用方使用服务令牌认证。
实机 ConPTY 检查见 [Windows 测试](../../tests/windows/README.md)。

`--ready-stdout-line` 是内部 CLI 开关。就绪行包含 Bearer 令牌，不能复制到交互终端、审计日志或诊断记录中。
