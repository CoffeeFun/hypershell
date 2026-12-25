# Windows Legacy compatibility

`windows-legacy` is an explicit compatibility profile, not the MXC offline
profile. Legacy uses a dedicated standard account and scoped file permissions.
The built-in profile uses a Windows Filtering Platform (WFP) fence for that
account's direct network traffic. Windows system DNS is inherited. Existing World-writable
objects can still be writable under the Codex-compatible token unless an
explicit filesystem rule denies or protects an object. Legacy must not be
advertised as the native MXC offline boundary. Its required controls describe
authenticated writes under the caller-selected workspace and account-scoped
direct traffic denial by default. Reports continue to mark the broader filesystem and
network controls partial; no global file-read allowlist or DNS block is claimed.
Existing private data outside the project relies on ordinary account ACLs.
Machine-readable reports identify the host ACL exceptions
(`global_reads` and `world_writable_writes`), inherited DNS and the lack of
an offline boundary. Traffic delegated to system services is not covered by
the account-scoped fence. The fence does not survive a Base Filtering Engine
(BFE) restart, and the preview does not continuously verify it during a run.

## Loopback TCP ingress

The built-in profile denies inbound connections. To allow a local client
to reach a service, set `ingress_default = "allow"` in the existing
`[network]` section of a custom Legacy profile. Omitting this key has
the same effect as setting it to `"deny"`.

WFP matches the entry image and job logon SID. Both endpoints must use
`127.0.0.1` over TCP. The rule covers every port, so the application can
bind port zero and report the assigned port to its client. The broker
does not discover listeners or publish ports. Clients on the same machine
can connect, so authenticate them in the application. IPv6, UDP and
non-loopback inbound traffic remain blocked. Outbound access still follows
`network.egress`, including its destination port restrictions.

## Install the explicit Legacy preview

Build the Windows release with the opt-in `legacy-dev-trial` Cargo feature.
Use `tools/windows/legacy-setup.ps1` from a trusted **LocalSystem** software
deployment session on a 64-bit Windows host. The preview has been exercised
on Windows 11 and Windows 10 Enterprise LTSC 2021 (build 19044).
The script does not self-elevate.

Setup tests the new worker with the same interactive logon type used for
jobs. By default, error 1385 stops installation without changing local
policy. If the policy administrator authorizes **Allow log on locally**
(`SeInteractiveLogonRight`) for the new worker, append
`-GrantWorkerInteractiveLogon` to the setup command below. Setup adds this
right only to that worker SID and only after error 1385, then retries once.
It leaves all other accounts and **Deny log on locally**
(`SeDenyInteractiveLogonRight`) unchanged. Deny takes precedence, including
through group membership. A failed retry rolls back the installation.
No restart is required.

Setup records a grant in the protected installation directory. Rollback
and removal revoke the grant made by setup. Keep the matching setup script
for removal. A policy refresh can still change the effective rights later.

Prepare the release executable and its SHA-256 from an independently trusted
source. On a clean machine, install the Microsoft Visual C++ x64
Redistributable if the supplied executable depends on the dynamic MSVC
runtime. Installation does not take application, workspace, tool or profile
paths. The caller selects the executable and profile on each job.

```powershell
.\tools\windows\legacy-setup.ps1 -Runtime C:\Staging\hypershell.exe `
  -Sha256 <trusted-sha256> -CallerSid <approved-caller-sid>
```

The approved user owns each work directory; use normal directory traversal
permissions for standard accounts. The installer binds an approved local or
domain user SID to a separate standard local worker. For a domain account,
append `-AllowDomainCaller`. Setup checks that the name and SID resolve to
the same user, which requires access to the domain when provisioning. Obtain
the caller SID from `whoami /user` in the ordinary user's session.
It does not add the caller or worker to administrators. Nothing is downloaded;
the worker credential is provisioned locally and never written in plaintext
to a file. Only one installation is supported. The service startup is manual;
start it again from a trusted management session when needed after a reboot.

For PowerShell scripts that use relative paths, choose a workspace outside
another user's private profile, such as the intended `C:\Projects` layout
with ordinary directory traversal. PowerShell can start at the drive root
when its file-system provider cannot resolve the workspace under the
worker's existing access rights, even though the process working directory
is correct. Legacy does not grant access to private ancestor directories.

The installation records only the worker, caller and journal identity.
A later job may use a different executable or a caller-supplied profile
without changing the installation. Approve installation only for a caller
trusted to select host networking and an unlimited wall time. Use the
matching CLI and broker release together. To migrate an older preview, remove it with the matching installer
before installing this release. Its protected installation records use an older
format.

### Host networking and workspace state

Omitting the entire `[network]` table and its subtables opts a Legacy profile
into host networking. Also remove `windows.legacy.direct_network` and `network`
from `runtime.required_controls` if present. This lets the worker reach services
accessible from the host. The built-in profile retains its WFP restrictions.

Use `[identity.environment]` to point `HOME`, `USERPROFILE`, `APPDATA`,
`LOCALAPPDATA`, `TEMP`, or `TMP` at directories within the workspace and
create those directories as the caller before launching. Other jobs retain
the private scratch defaults. These settings do not grant additional file
access or bypass the broker's workspace and ACL checks.

### Wall time

The built-in `windows-legacy` profile uses a 120-second wall time. To
change it, create a user profile with `hypershell profile init my-agent
--from windows-legacy`, set `[resources].wall_time = "unlimited"`, then
pass `my-agent` to `--profile`. The broker compiles the submitted source
for that job. Queue admission, cancellation, output and cleanup limits still
apply. Use `--timeout-ms` for a single shorter run. An unlimited job can
keep another workspace waiting until its independent [572-second admission
deadline](#workspace-admission).

### Interactive terminal

A Legacy-enabled build supports ConPTY when stdin, stdout and stderr are
attached to the caller's console and no `--stdin` file is supplied. The
service starts the workload with the existing restricted worker token and
Job Object. Keyboard input and window resizing use the authenticated
service connection. The combined terminal stream counts towards the
stdout and overall output budgets.

### Run with a selected profile

In the ordinary caller's shell, use their normal copy of the same release CLI:

```powershell
$shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
hypershell run --profile windows-legacy --workspace C:\Projects\MyProject -- `
  $shell -NoProfile -Command 'Get-Location'
```

When a protected Git for Windows installation is present under Program Files,
the Legacy runner adds the installed Git command directory to the job's
`PATH`. A job that launches Git Bash directly also gets its installed Unix
tools. The runner supplies
Git's ownership exception for only the job's validated workspace path using
process-local command configuration. It clears broader `safe.directory`
entries from earlier scopes for these Git invocations, disables Git hooks
and fsmonitor by default, and leaves machine and user Git configuration
files untouched. Repository-selected helpers and filters run under the same
Legacy token and Job Object as Git.

Uninstall from the trusted session with `.\tools\windows\legacy-setup.ps1 -Remove`.
The script refuses an unrecognized service or pending recovery. After a
service crash or host power loss, use Windows **Restart**, not a service
restart, sleep, hibernation or Fast Startup shutdown. Once the installed
service is running again, the approved ordinary caller can use the usual
`hypershell run --profile windows-legacy` command. Before admitting that
request, the service checks the prior Windows boot marker, restores recorded
ACLs, and cleans up recorded network and namespace state. Starting the service
or running `hypershell check` does not repair files. A successful readiness
probe is not proof of completed recovery.

A protected directory created just before an interruption can be recognized
even if the file-identity receipt was not yet written. The service checks its
original protected owner and access descriptor, including the unique marker
set at creation, and removes it only if empty. Already recorded directories
still require the exact saved file identity.

If the workspace, ACLs or saved identities no longer match, or if an older
or incomplete record cannot prove ownership of a created directory, the
service refuses the run and preserves the unresolved record. Do not delete
records, remove the worker, or force uninstallation. Preview tests should
use a disposable VM with a pre-install checkpoint that includes the workspace
volume. Normal install and uninstall do not change the MXC profile.

### Worker logon denied (Windows error 1385)

After installation, a Group Policy refresh can revoke the worker's logon
right or add a deny rule. On error 1385,
`run` reports that the worker logon was denied and the command was not
executed. Verify the installed worker's current SID, effective allow and
deny rights, and group membership. The policy administrator must grant the
required right before retrying the same workload using an absolute
PowerShell path and workspace. Legacy uses `LOGON32_LOGON_INTERACTIVE` and
does not change Windows login rights, retry as the caller, or fall back to
another logon type or an unsandboxed run.

## First execution path

1. The trusted installer/provisioner establishes a local standard account
   and binds its SID to the host installation. Its credentials are never
   taken from project configuration, the command line, or workload ambient
   environment. Do not discover the expected account by trusting whichever
   token a workload supplies. No request may switch to another account.
   Each job pins the caller-selected workspace and executable from the
   volume root. The workspace must be owned by the authenticated caller.
   Keep normal caller-only inherited access for private files and directory
   traversal for the worker where needed by Windows tools. The exact Windows
   PowerShell executable in System32 may have servicing hard links; the
   launcher still verifies its file identity and pins its path. Workspace
   files subject to ACL changes must remain single-linked.
2. The controller opens the account's direct-traffic fence and verifies
   required sandbox controls before allowing a child to run. Filesystem
   authorization must cover both normal and restricting SID checks and give
   protected descendants explicit denial. If a path cannot be enforced,
   reject the job before creating a runnable child. Windows path aliases and
   junctions cannot be accepted based only on string-prefix comparisons.
3. The trusted runner derives a fresh task token and asks Windows to
   enroll the suspended workload in the controller's kill-on-close Job
   Object at process creation. Before resuming it, verify its Job
   membership. Only the designated stdin/stdout/stderr handles are
   inherited; the Job handle itself is not. The execution context is
   isolated from the interactive desktop, and the runner builds the
   initial environment from trusted inputs and an authorized private
   user directory, not the host user's environment.
4. On exit, cancellation, or launch failure, confirm the job contains no
   live processes before releasing the direct-traffic fence and removing
   task-specific authorization. If the trusted controller crashes, the
   same lifetime owner must not let the firewall fence disappear while an
   untrusted process is still running. A tested session-independent fence can
   retain exact account-scoped block rules after its WFP handle closes. To
   use it at runtime, the controller must durably record the exact keys before
   installation, recover them only from a trusted record, and handle a BFE
   restart. Static WFP rules do not persist across BFE restart or reboot.

## Status endpoint during integration

The Windows Service Control Manager (SCM) owns the named
`HyperShellLegacy` service. For the Legacy profile, `check` can report
`probe.details.local_status_reachable`. The client compares the local
pipe server's process ID with the active dedicated SCM service before
sending its fixed status greeting. The service verifies the caller from
the Windows token attached to that message. No command, environment, or
path can be passed through the status protocol. A reachable endpoint
does not make the Legacy execution backend available. In a build with
the opt-in Legacy feature, a separate authenticated probe reports
infrastructure readiness, protocol version and recovery state, and lets the
explicit profile enter the same Runtime used by CLI and SDK. Every launch
still checks the selected workspace, executable and submitted policy again
before applying host changes.

## First acceptance

Use a disposable workspace and account. Start one fixed PowerShell command
through the real launch primitive. Validate argument boundaries, binary
stdio, workspace writes, readable-but-protected files, an explicit deny,
and a paired IPv4/IPv6 TCP/UDP direct-network witness. Observe a descendant
that has started, cancel the job, and confirm the descendant is gone before
removing grants or rules. Launch/setup failures must not start the workload.
Run both profiles with the same PowerShell executable, including the built-in
Windows PowerShell 5.1 baseline. A VM with MXC can
qualify the Legacy implementation when it is explicitly selected, but it
cannot qualify operation on a genuinely non-MXC Windows build. Both
explicit profiles are held to the same public smoke-test contract.

Builds without the opt-in Legacy feature, installations without a trusted
infrastructure record, and policies the Legacy backend cannot enforce fail
closed. The privileged account-native fixture is separate from the documented
installer; its passing probes are not a substitute for the common suite.

## Workspace admission

The preview accepts up to four simultaneous run connections. Each workspace
authorization covers the planned objects under the selected writable roots.
The broker grants new workspace authorizations in FIFO order. Compatible jobs
may join the active authorization while other workspaces wait.

Each waiter has **572 seconds** to obtain admission, including when the
selected profile has `wall_time = "unlimited"`. For example, if an agent
in workspace A remains active throughout that interval, a request for B
expires before launch. The agent in A keeps running. Stop the agent or
wait for the last job in A to finish before retrying B.

The broker reports `Legacy workspace admission timed out after 572 seconds`
with exit code 125 and the actual `queue_duration`. No payload started
(`workload_executed = false`). Queue saturation, cancellation while waiting
and unconfirmed cleanup have distinct diagnostics. An unrelated active
lease does not count as a cleanup failure for a rejected waiter. A timeout
after launch uses exit code 124.

### Verify the selected deadline

Use the approved ordinary caller, built-in Windows PowerShell and a
matching checkout and runtime. Run both commands from the repository root
against the same installation. The tests create disposable workspaces.

```powershell
$env:PYTHONPATH = (Resolve-Path .\python).Path
$runtime = (Get-Command hypershell.exe).Source
python tests/windows/legacy_wall_time.py --runtime $runtime --workspace-parent C:\Projects --wall-time 120s
python tests/windows/legacy_wall_time.py --runtime $runtime --workspace-parent C:\Projects --wall-time unlimited --queue
```

Both runs check switching profiles, a shorter Job deadline, output
limits, cancellation and a 125-second payload. The optional `--queue`
case adds about ten minutes to verify cross-workspace cancellation, timeout
and subsequent reuse. On an MXC host, `python tests/windows/smoke.py --runtime
$runtime --long-wall-time` exercises the 125-second unlimited case for MXC.


## Per-job limits

The broker validates memory, CPU and process counts independently and applies [defaults](resources.md#per-job-memory-cpu-and-process-limits) to missing values. Reinstall Legacy after upgrading. Older brokers reject the new fields sent by the client.
