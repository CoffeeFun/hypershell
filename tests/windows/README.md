# Windows MXC acceptance

Run from an ordinary account on a Windows 11 x64 VM. The host must allow
IPv4 and IPv6 loopback for the unsandboxed control commands.

```powershell
$manifest = 'crates/hypershell-backend-windows/Cargo.toml'
cargo test --manifest-path $manifest --target x86_64-pc-windows-msvc --locked --lib
cargo build --manifest-path $manifest --target x86_64-pc-windows-msvc --features cli --locked --release
$runtime = (Resolve-Path 'crates/hypershell-backend-windows/target/x86_64-pc-windows-msvc/release/hypershell.exe').Path
& $runtime check --probe-only --json
py -m build --wheel python
py -m pip install (Get-ChildItem python/dist/*-win_amd64.whl | Select-Object -ExpandProperty FullName)
py tests/windows/smoke.py --runtime $runtime --sdk --require-deny-glob
```

Use a clean Python environment for the wheel installation. Both CLI and SDK
exercise the implicit Windows profile and verify workspace writes and denial
of a file the host can read. A missing executable checks both interfaces
report runtime status 125, no workload stdout, and a useful diagnostic;
the SDK must also report no process ID and a runtime error. The SDK test runs against the installed
bundle and checks IPv4 and IPv6 loopback denial against reachable host
listeners and round-trips binary data over stdin and stdout. On MXC it
also waits for both stdout and stderr fragments without a newline before
allowing the workload to finish, then checks the complete output. The timeout,
cancellation, disconnect and foreground-exit cases exercise task cleanup.
Cancellation, disconnect and foreground exit hold a Windows synchronization
handle to a live descendant to confirm exit.
The installed SDK also exercises `Executor.run(code=...)`,
`Executor.run(path=...)`, and `Executor.call(...)`. The SDK supplies the
base interpreter of the calling Python environment, and the MXC policy
grants that interpreter installation read-only access for Python jobs.

## MXC interactive terminal acceptance

From a logged-in Windows desktop, install the test-only PTY driver and run
the terminal smoke against an MXC profile that grants the calling Python
installation read access and the supplied workspace write access:

```powershell
py -m pip install pywinpty
py tests/windows/terminal_smoke.py --runtime $runtime --profile C:\Test\coding-agent.toml
```

The test exercises real ConPTY input, output, initial window size, resize,
filesystem isolation, normal exit, timeout and descendant cleanup, output limits and redirected
binary stdin/stdout. For a complete CodeAgent installation, also supply
`--codeagent C:\Test\bin\codeagent.exe` and, if applicable,
`--settings C:\Test\agent-settings.json`. The optional test launches its
bundled terminal diagnostic and standalone TUI, opens help, then quits.

For a Legacy installation, run the same terminal harness with the approved
caller and an authorized workspace parent:

```powershell
py tests/windows/terminal_smoke.py --runtime $runtime --profile C:\Test\legacy-coding-agent.toml --workspace-parent C:\Test\projects --legacy
```

This creates 80 worker-owned state files, reopens the same workspace in a
second terminal job, verifies read/write access, and exercises a 160,000-character
input burst with a delayed reader. It verifies grants across ACL journal batches
and checks that a workspace over the 16,384-object inspection limit is rejected
before the payload executes.

Use `--require-deny-glob` for Windows MXC release acceptance. The CLI test
checks Profile and Job glob denies, unaffected files, per-pattern match counts,
removal of overlapping read-only and read-write grants, writable ancestor
warnings and rejection of matching reparse points. The flag requires the
built-in `windows-tool-execution` profile (also the default) and native
deny-path support. Missing prerequisites produce `UNVERIFIED` and exit status 2.
Release acceptance also requires the remaining native filesystem and network
policy scenarios.

For routine MXC testing, omitting the flag allows the other checks to pass
on hosts without native deny-path support. The final `SKIP` line identifies
the unverified glob checks. Legacy runs do not exercise MXC glob denies.

For an apples-to-apples run, use the same candidate build, PowerShell
executable, and SDK wheel in both invocations. Only the selected profile
changes; workspace, launch failure, exit status, direct loopback, binary
stdio, and task cleanup assertions are shared. DNS behavior and the
absence of PSEC are separate platform qualifications, not weaker common
assertions. The default-MXC regression is also tested when omitting
`--profile`.

Before running any Legacy smoke or qualification command below, use the
ordinary caller approved by the Legacy installation. Both `smoke.py` and
`qualify_legacy.py` create their temporary workspaces with Python's
`tempfile`. Set `TEMP` and `TMP` in this caller's PowerShell session to an
existing caller-owned directory on a local NTFS volume, for example:

```powershell
$workspaceParent = (Resolve-Path -LiteralPath 'C:\Test\projects').Path
$env:TEMP = $workspaceParent
$env:TMP = $workspaceParent
py -c "import tempfile; print(tempfile.gettempdir())"
```

Verify the printed path is that caller-owned parent before continuing.
Python creates disposable workspaces beneath it. Keep the same temporary
parent for both profiles when comparing MXC and Legacy.

```powershell
py tests/windows/smoke.py --runtime $runtime --profile windows-tool-execution --powershell $pwsh --sdk
py tests/windows/smoke.py --runtime $runtime --profile windows-legacy --powershell $pwsh --sdk
py tests/windows/legacy_generic.py --runtime $runtime --workspace-parent C:\Test\projects
```

`legacy_generic.py` checks infrastructure readiness, runs an unregistered
executable, then runs the same PowerShell listener with two dynamically
assigned TCP ports on `127.0.0.1`. The host checks both connections and the
listener's accepted count. Both must fail with `ingress_default = "deny"` and
succeed with `"allow"`. Direct egress stays denied in both profiles. In an
isolated VM, also verify that UDP, IPv6, non-loopback traffic and listeners
in a different child image remain blocked.

Exercise service-style workloads with a generic executable and a caller-selected
profile. Verify independent stdout and stderr delivery, a silent startup,
cancellation, and process-tree cleanup. Product launcher and API checks belong
to the caller's acceptance suite.

## Legacy qualification (not part of the runtime)

Once a candidate runtime exists, prove the native guest does not offer PSEC
using the original binary, then exercise explicit Legacy selection and the
same Windows behavior checks using the candidate. A newer Windows VM with working
PSEC must be rejected as evidence for this gate; it is still useful for MXC
regression. Include `--sdk` with the candidate wheel installed in an isolated
Python environment to cover the SDK path.

```powershell
py tests/windows/qualify_legacy.py --mxc-baseline C:\Test\baseline\hypershell.exe --runtime C:\Test\candidate\hypershell.exe --sdk
```


When the ordinary Legacy caller cannot open a worker descendant with
`SYNCHRONIZE` access, use an independent SYSTEM observer in the disposable VM.
Create a fresh empty directory accessible to the ordinary caller and SYSTEM.
The observer directory only exchanges cleanup witnesses; keep the caller's
`TEMP` and `TMP` set to the caller-owned workspace parent as above.
Run the first command in the trusted SYSTEM session, then run the second
command in the approved ordinary caller session. The same process handle is
held across each cancel, disconnect, or foreground exit operation.

```powershell
py tests/windows/legacy_tree_observer.py --directory C:\Test\observe
py tests/windows/qualify_legacy.py --mxc-baseline C:\Test\baseline\hypershell.exe --runtime C:\Test\candidate\hypershell.exe --sdk --tree-observer-dir C:\Test\observe
```

### Distinguishing VM mechanism tests from native no-MXC acceptance

A VM with PSEC can cover mechanism tests and explicit Legacy execution,
but it cannot qualify a host without MXC. The no-MXC runner requires the
original binary to explicitly report PSEC absent; a build number or a
substituted mock probe is not enough. It records the Windows edition and
build, selected backend, and both executable hashes before running smoke.
Legacy checks direct network blocking and inherits system DNS; do not
interpret the result as full offline isolation.

### Legacy workspace metadata acceptance

Run with the installed Legacy service and a caller-owned workspace parent. The
script uses disposable workspaces. It verifies file and directory deletion,
file creation and moves under `.git`, and preservation of `.agents` and
`.codex`. It also checks restored ACLs and whether a follow-up task can start.

```powershell
py tests/windows/legacy_deletion.py --runtime $runtime --workspace-parent C:\Test\projects
```

Use `--concurrency-only` to check that both writers see each other's markers,
ACLs remain active until the last writer exits, and different workspaces queue.
Use `--concurrency` to run those checks alongside the deletion suite.

### Legacy Git for Windows acceptance

Use the installed Legacy service, a caller-owned workspace parent, and a
protected Git for Windows installation outside the project tree. Run from
the approved ordinary caller account.

```powershell
py tests/windows/legacy_git.py --runtime $runtime --workspace-parent C:\Test\projects --git-root 'C:\Program Files\Git'
```

The runner creates small disposable Git repositories and checks `git status`
directly through `cmd/git.exe`, through `usr/bin/bash.exe`, and through Windows
PowerShell. It verifies that Git trusts only the current workspace, checks the
direct and Bash command-rule denials for D-45–D-48, and confirms each denied
operation preserves the repository before testing the same operation as the
host caller. D-54 attempts a push to a caller-only bare repository outside
the workspace, checks preservation of the remote, and requires a successful
host push to the same target. A separate control checks that the worker
cannot read or overwrite a caller-only file. Results are emitted as JSON
lines. The runner retains failed fixtures for inspection.

### Product guard qualification (disposable Windows VM)

The Windows account-native test binary includes the ignored test
`guard_acceptance::product_guard_start_and_cleanup`. Run it only as SYSTEM in
a disposable workgroup VM, with `HYPERSHELL_TEST_PRODUCT_GUARD_ROOT` pointing
to a freshly provisioned local NTFS fixture. Use a protected SYSTEM-owned
`journal` directory with inheritable full control for SYSTEM and Builtin
Administrators only. In a separate `work` directory readable by Builtin
Users, create `task-temp` and two SYSTEM-owned files with protected DACLs:
`allowed.txt` (Users read-only) and `protected-world.txt` (Everyone modify).
Both must initially contain exactly `fixture`, without a line ending.

The test verifies a mismatched account SID is rejected before authorization,
and checks the persisted lease during file authorization. It drives the
actual guard through a missing executable and a fixed restricted process
that writes only the allowed file. Verify the original file security
descriptors match exactly before and after the test. The Win11 26H2 VM passed
this test with a clean journal and no disposable account left. This does
not qualify an installed CLI, interrupted file-ACL recovery, or a host
without MXC.

## MXC network acceptance

On Windows 11 x64 with PSEC, use a Python installation with requests, inbox curl.exe and working HTTPS to example.com and example.org. Run both shells against the matching wheel and runtime.

```powershell
python tests/windows/smoke.py --runtime $runtime --sdk --require-network
python tests/windows/smoke.py --runtime $runtime --sdk --require-network --powershell (Get-Command pwsh.exe).Source
```

To use your own endpoints, append `--network-target one.example.net --network-denied two.example.net` to both commands, substituting two distinct public DNS names. Both must resolve on the controller and serve trusted HTTPS on port 443. The primary must return 200 for GET / without redirecting. The second is denied by the primary policy and allowed by the concurrent job, which denies the primary. The direct socket check uses an address resolved by the controller.

With `--sdk`, verify dedicated listener attribution, the TLS mode, a null CA path for passthrough, a populated path for termination and the denial reasons in the audit. A passing test does not establish caller identity for local host processes. Windows PSEC acceptance is pending.

The UDP checks need a routed IPv4 interface with UDP ports 53 and 853 free. They verify delivery from the host first and then require that no sandbox datagram arrives. Windows may report a successful send even when WFP drops the packet.

Check offline and host access, proxy-only loopback, direct socket error 10013, direct TCP/UDP denial on ports 53 and 853 (system DNS is inherited and logged separately), CONNECT status and audit, SNI mismatch, concurrent policies, method/path filtering, trust failure and cleanup. Record the PowerShell 5.1 auto-proxy result. CLI coverage runs without the wheel when omitting `--sdk`.

### Shared gateway checks

1. Hold two concurrent proxy jobs open in **one controller process**. Verify the same `gateway_instance`, distinct ports, one gateway.exe child, and successful requests through each assigned port. Try the opposite port from each container and require WFP denial. From the host, send CONNECT to the shared default listener and expect HTTP 503.
2. In offline and proxy modes, run a TCP listener for each ingress setting. Test from a private LAN peer and from host loopback. Allow should admit the LAN peer only. Offline deny should block both. Verify that proxy policies with deny or omitted ingress fail before launch. Check that `mxc_ingress` matches `network_ingress` on successful launches. Use host mode as a positive control.
3. Stop gateway.exe during concurrent jobs. Verify failed connections and `network_proxy_error`, then a fresh identity on the next prepare. Check that the gateway process, temporary directory and AppContainer profile disappear on normal controller exit. After a forced exit check stale cleanup on restart.
4. On Windows 11 24H2 or later repeat with 1, 4 and 16 active jobs before and after the change. With the Python SDK installed, run `python tests/windows/smoke.py --runtime $runtime --measure-gateway` against each binary. This uses one stdio client per batch and invokes `tools/measure-windows-gateway-memory.ps1` after all jobs connect. Compare combined private bytes and working sets against the reported 184% increase, recording the OS build and workload. Expect one gateway and a small incremental cost per job.

## Per-job limits

Run `py tests/windows/smoke.py --runtime $runtime --resource-limits` on an idle host.
For Legacy add `--profile windows-legacy` after installing the matching broker.
Add `--sdk` with a matching wheel to verify reported defaults and policy hashes.
These cases exercise memory failure and recovery, output delivery, concurrent
jobs, process slot reuse and CPU throttling, including the default CPU cap.
