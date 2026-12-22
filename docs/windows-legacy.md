# Windows Legacy compatibility

`windows-legacy` is an explicit compatibility profile, not the MXC offline
profile. It requires a dedicated standard account, scoped file permissions,
and a Windows Filtering Platform (WFP) fence for that account's direct
network traffic. Windows system DNS is inherited. Existing World-writable
objects can still be writable under the Codex-compatible token unless an
explicit filesystem rule denies or protects an object. Legacy must not be
advertised as the native MXC offline boundary. Its required controls describe
authenticated writes under the installed project scope and account-scoped
direct traffic denial. Reports continue to mark the broader filesystem and
network controls partial; no global file-read allowlist or DNS block is claimed.
Existing private data outside the project relies on ordinary account ACLs.
Machine-readable reports identify the host ACL exceptions
(`global_reads` and `world_writable_writes`), inherited DNS and the lack of
an offline boundary. Traffic delegated to system services is not covered by
the account-scoped fence. The fence does not survive a Base Filtering Engine
(BFE) restart, and the preview does not continuously verify it during a run.

## Install the explicit Legacy preview

Build the Windows release with the opt-in `legacy-dev-trial` Cargo feature.
Use `tools/windows/legacy-setup.ps1` from a trusted **LocalSystem** software
deployment session on a 64-bit Windows host. The preview has been exercised
on Windows 11 and Windows 10 Enterprise LTSC 2021 (build 19044).
The script does not self-elevate.

The dedicated worker must have the effective **Allow log on locally**
(`SeInteractiveLogonRight`) user right before accepting Legacy workloads.
Deployment creates the worker and reports its account name, SID and registered
PowerShell path. Have the authorized Windows policy administrator grant the
right to that exact worker SID while preserving the existing entries. Verify
that the worker and its groups do not have **Deny log on locally**
(`SeDenyInteractiveLogonRight`), which takes precedence. On domain-managed
devices, verify the effective policy. The next logon uses the new right
without a Windows restart. Repeat this step if provisioning creates a worker
with a new SID.

Prepare the release executable and its SHA-256 from an independently trusted
source. On a clean machine, install the Microsoft Visual C++ x64
Redistributable if the supplied executable depends on the dynamic MSVC
runtime. Register the built-in Windows PowerShell or a machine-wide PowerShell
installation. For Python Executor, optionally register a Python interpreter
under administrator-controlled Program Files. Do not register an installation
whose DLL or module directories are writable by ordinary users. Add `-Git`
to opt in to 64-bit Git for Windows installed under the OS-default Program
Files directory, in its standard `Git` subdirectory. Setup registers the
absolute paths to `cmd\git.exe`, `mingw64\bin\git.exe`, and
`usr\bin\bash.exe` for direct execution. An update that replaces a
registered image requires removing and provisioning the service again.

```powershell
$shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
.\tools\windows\legacy-setup.ps1 -Runtime C:\Staging\hypershell.exe `
  -Sha256 <trusted-sha256> -CallerSid <approved-caller-sid> -ProjectParent C:\Projects `
  -PowerShell $shell
```

Choose a fixed, local NTFS project parent on the same volume as ProgramData,
not the drive root. The approved user owns each work directory below it; use
normal directory traversal permissions for standard accounts. The current
exact-file plan accepts at most 64 existing objects, including the workspace
root, before ownership-based filtering; use a small disposable workspace for
preview validation. The installer registers an approved local caller SID and
creates a separate standard local worker. Both SIDs must belong to the
same machine's local account namespace; domain caller SIDs are not accepted
by this preview. Obtain the caller SID from `whoami /user` in the
ordinary user's session, not from the LocalSystem deployment session.
It does not add the caller or worker to administrators. Nothing is downloaded;
the worker credential is provisioned locally and never written in plaintext
to a file. Only one installation is supported. The service startup is manual;
start it again from a trusted management session when needed after a reboot.

For PowerShell scripts that use relative paths, choose a project parent
outside another user's private profile, such as the intended `C:\Projects`
layout with ordinary directory traversal. PowerShell can start at the drive
root when its file-system provider cannot resolve the workspace under the
worker's existing access rights, even though the process working directory
is correct. Legacy does not grant access to private ancestor directories.

The registration binds to the exact Legacy profile digest selected at installation. To upgrade an
existing preview installation to a release with new built-in command rules,
uninstall and provision it again from the trusted deployment session. Use the
matching CLI release for subsequent jobs.

### Wall time

The default registration pins the 120-second `windows-legacy` profile. For an
unlimited registration, add `-UnlimitedWallTime` to the trusted installation
command. In a copy of the matching release's `windows-legacy` profile, change
only `[resources]` → `wall_time = "unlimited"`. Pass that file to `--profile`.
The broker checks the exact installed digest at launch. Changing a client
profile alone cannot remove an installed limit. Changing the registration
requires provisioning again. Queue admission, cancellation, output and
cleanup limits still apply. Use `--timeout-ms` for a single shorter run.
An unlimited job can keep another workspace waiting until its independent
[572-second admission deadline](#workspace-admission).

### CodeAgent Core service registration

A CodeAgent deployment registers the protected `codeagent.exe` image together
with the `windows-legacy-core` policy. Add `-CodeAgent` and `-AgentService` to
the trusted installation command. This service registration accepts only
`codeagent.exe serve --host 127.0.0.1 --port 0` as a direct launch.
The broker verifies protected ownership and ACLs at registration and
launch. Service mode requires the ready option and does not accept
payload stdin. Ordinary registrations retain batch capture. The host TUI
is not a Legacy entry. Use `--ready-stdout-line` so the launcher can read the
Core handshake while the job is still running. See
[examples/codeagent](../examples/codeagent/README.md).

The service profile uses unlimited wall time. After the ready line, Legacy
keeps draining both streams and retains a bounded tail within the
combined budget. The CLI does not replay service output. It writes
`hypershell: ready-pid=<pid>` to stderr before the one-line stdout
handshake. The launcher's optional stdin pipe must remain open and
empty for the session. Closing it cancels the service job. Reinstall to
change the registered Core image or policy digest.

In service mode only, the broker creates the protected scratch tree
directly under pinned ProgramData. This lets Core check parent attributes
on its way to its per-logon home without granting access to the broker's
installation or journal. The home is temporary. In the same service mode
the broker copies the registered caller's `.cac\settings.json` into that
home after verifying the file owner. Core therefore sees the caller's
model configuration without receiving access to the caller profile. The
copy is discarded with the scratch tree.

The account-wide WFP blocks remain installed. Before starting Core, the
broker resolves the HTTPS `apiBaseUrl` values in those settings and adds
dynamic connect permits for only those IPv4 addresses and ports, matching
the registered image and job logon SID. Before forwarding readiness,
the broker looks up the started PID's sole IPv4 TCP listener in the Windows
owner table, requires an unambiguous `127.0.0.1` endpoint and checks it again
after installing the filter. A higher-weight dynamic receive/accept permit
in the same sublayer matches only the registered image, job logon SID,
TCP, both loopback addresses and that local port. This is a service-only
exception to default-deny ingress, not a client identity check: local
clients still need the bearer token. The receive permit grants no other
inbound access. Model egress is limited to the resolved settings endpoints.
Both sessions close on job completion or broker process exit.

### Run with the default registration

In the ordinary caller's shell, use their normal copy of the same release CLI:

```powershell
$shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
hypershell run --profile windows-legacy --workspace C:\Projects\MyProject -- `
  $shell -NoProfile -Command 'Get-Location'
```

With Git for Windows registered by the installer, the Legacy runner adds the
installed Git command directory to the job's `PATH`. A job that launches
Git Bash directly also gets its installed Unix tools. The runner supplies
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

Installation and `hypershell check` can succeed even when Windows policy
does not grant the dedicated worker `SeInteractiveLogonRight`. On error 1385,
`run` reports that the worker logon was denied and the command was not
executed. Verify the registered worker's current SID, effective allow and
deny rights, and group membership. The policy administrator must grant the
required right before retrying the same workload using the registered
PowerShell and workspace. Legacy uses `LOGON32_LOGON_INTERACTIVE` and
does not change Windows login rights, retry as the caller, or fall back to
another logon type or an unsandboxed run.

## First execution path

1. The trusted installer/provisioner establishes a local standard account
   and binds its SID to the host installation. Its credentials are never
   taken from project configuration, the command line, or workload ambient
   environment. Do not discover the expected account by trusting whichever
   token a workload supplies. No request may switch to another account.
   The installer separately registers the approved NTFS project parent and
   PowerShell and optional Python and Git for Windows image identities. The scoped path accepts only a strict
   descendant owned by the authenticated caller under that parent; each
   task rechecks its stable file identity. Keep normal caller-only inherited
   access for private files and directory traversal for the worker where
   needed by Windows tools. No executable can be registered from the writable
   project tree. The exact Windows PowerShell executable in System32 may
   have servicing hard links; registration still verifies its file identity
   and pins its path. Workspace files subject to ACL changes must remain
   single-linked.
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
the opt-in Legacy feature, a separate authenticated readiness response confirms
an installed scoped registration and lets the explicit profile enter the same
Runtime used by CLI and SDK. Every launch still checks its selected workspace,
registered executable and stored policy again before applying host changes.

## First acceptance

Use a disposable workspace and account. Start one fixed PowerShell command
through the real launch primitive. Validate argument boundaries, binary
stdio, workspace writes, readable-but-protected files, an explicit deny,
and a paired IPv4/IPv6 TCP/UDP direct-network witness. Observe a descendant
that has started, cancel the job, and confirm the descendant is gone before
removing grants or rules. Launch/setup failures must not start the workload.
Run both profiles with the same registered PowerShell, including the built-in
Windows PowerShell 5.1 baseline. A VM with MXC can
qualify the Legacy implementation when it is explicitly selected, but it
cannot qualify operation on a genuinely non-MXC Windows build. Both
explicit profiles are held to the same public smoke-test contract.

Builds without the opt-in Legacy feature, installations without a trusted
scoped registration, and policies other than the registered built-in profile
fail closed. The privileged account-native fixture is separate from the documented installer;
its passing probes are not a substitute for the common suite.

## Workspace admission

The preview accepts up to four simultaneous run connections. Each workspace
authorization covers up to 64 existing file objects. The broker grants new
workspace authorizations in FIFO order. Compatible jobs may join the active
authorization while other workspaces wait.

Each waiter has **572 seconds** to obtain admission, including when the
installed profile has `wall_time = "unlimited"`. For example, if an agent
in workspace A remains active throughout that interval, a request for B
expires before launch. The agent in A keeps running. Stop the agent or
wait for the last job in A to finish before retrying B.

The broker reports `Legacy workspace admission timed out after 572 seconds`
with exit code 125 and the actual `queue_duration`. No payload started
(`workload_executed = false`). Queue saturation, cancellation while waiting
and unconfirmed cleanup have distinct diagnostics. An unrelated active
lease does not count as a cleanup failure for a rejected waiter. A timeout
after launch uses exit code 124.

### Verify the installed deadline

Use the registered ordinary caller, built-in Windows PowerShell and a
matching checkout and runtime. Run the command for the current installation
from the repository root. The tests create disposable workspaces and leave
the installed registration unchanged.

```powershell
$env:PYTHONPATH = (Resolve-Path .\python).Path
$runtime = (Get-Command hypershell.exe).Source
# Default registration
python tests/windows/legacy_wall_time.py --runtime $runtime --workspace-parent C:\Projects --registration 120s
# Registration provisioned with -UnlimitedWallTime
python tests/windows/legacy_wall_time.py --runtime $runtime --workspace-parent C:\Projects --registration unlimited --queue
```

Both runs check the mismatched profile, a shorter Job deadline, output
limits, cancellation and a 125-second payload. The optional `--queue`
case adds about ten minutes to verify cross-workspace cancellation, timeout
and subsequent reuse. On an MXC host, `python tests/windows/smoke.py --runtime
$runtime --long-wall-time` exercises the 125-second unlimited case for MXC.
