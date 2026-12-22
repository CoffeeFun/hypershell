# Host launcher: keep Core and tools inside Legacy, keep the TUI on the host.
# Do not copy the inner hypershell invocation into an interactive terminal;
# the ready line contains a bearer token and must travel on a private pipe.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Workspace,
    [string]$ReleaseRoot = $PSScriptRoot,
    [string]$CorePath,
    [string]$RuntimePath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-ExistingFile([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular file: $Path"
    }
    return $item.FullName
}

function Assert-CoreListener([uint16]$Port, [uint32]$CorePid) {
    # The ready URL comes from the payload; its PID must own the actual socket.
    $listeners = @(NetTCPIP\Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop |
        Where-Object { $_.LocalAddress -in @('127.0.0.1', '0.0.0.0') })
    if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1' -or
        $listeners[0].OwningProcess -ne $CorePid) {
        throw 'The ready endpoint does not belong to the Legacy Core.'
    }
}

function Get-CoreStatusCode([string]$Url, [string]$Token, [string]$Method) {
    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Proxy = $null
    $request.Method = $Method
    if ($Method -eq 'POST') { $request.ContentLength = 0 }
    $request.AllowAutoRedirect = $false
    $request.Timeout = 5000
    $request.ReadWriteTimeout = 5000
    $request.Headers.Add('Authorization', "Bearer $Token")
    try {
        $response = $request.GetResponse()
    } catch [System.Net.WebException] {
        $response = $_.Exception.Response
        if (!$response) { throw }
    }
    try { return [int]$response.StatusCode } finally { $response.Dispose() }
}

$root = (Resolve-Path -LiteralPath $ReleaseRoot).Path
$workspacePath = (Resolve-Path -LiteralPath $Workspace).Path
if (!(Test-Path -LiteralPath $workspacePath -PathType Container)) { throw 'Expected a workspace directory.' }
if (!$RuntimePath) { $RuntimePath = Join-Path $root 'hypershell.exe' }
if (!$CorePath) { $CorePath = Join-Path $root 'codeagent.exe' }
$hypershell = Resolve-ExistingFile $RuntimePath
$core = Resolve-ExistingFile $CorePath
$tui = Resolve-ExistingFile (Join-Path $root 'tui\codeagent-tui.exe')

$start = New-Object Diagnostics.ProcessStartInfo
$start.FileName = $hypershell
$start.Arguments = @(
    'run',
    '--profile', 'windows-legacy-core',
    '--workspace', ('"' + $workspacePath + '"'),
    '--ready-stdout-line',
    '--',
    ('"' + $core + '"'),
    'serve',
    '--host', '127.0.0.1',
    '--port', '0'
) -join ' '
$start.UseShellExecute = $false
# Keep this pipe open until the job exits. EOF cancels the CLI if the launcher dies.
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$start.StandardOutputEncoding = [Text.Encoding]::UTF8
$start.CreateNoWindow = $true
$legacy = [Diagnostics.Process]::Start($start)
$pidLine = $legacy.StandardError.ReadLineAsync()
$tuiProcess = $null
$exitCode = 0
$token = $null
$baseUrl = $null
try {
    # Workspace admission can take up to 572s before the Core ready line.
    if (!$pidLine.Wait(610000)) { throw 'Timed out waiting for the Legacy Core PID.' }
    $null = $legacy.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    if ($pidLine.Result -notmatch '^hypershell: ready-pid=([1-9][0-9]*)\z' -or !$pidLine.Result) {
        # Never forward arbitrary child output or parser exceptions to the terminal.
        if ($pidLine.Result -match 'OS status Some\(1060\)') {
            throw 'HyperShellLegacy is not installed (Windows 1060). Deploy the matching Legacy service before running this launcher.'
        }
        if ($pidLine.Result -match 'unknown (option|profile)|unrecognized (option|profile)') {
            throw 'This HyperShell CLI does not recognize the service profile or ready option. Check -RuntimePath.'
        }
        throw 'Legacy did not report a Core PID. Check the CLI build, HyperShellLegacy service, registration and workspace.'
    }
    $expectedPid = [uint32]$Matches[1]
    $line = $legacy.StandardOutput.ReadLineAsync()
    if (!$line.Wait(5000)) { throw 'Timed out waiting for the Legacy ready line.' }
    $null = $legacy.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
    try {
        $ready = $line.Result | ConvertFrom-Json -ErrorAction Stop
        $valid = $ready.type -ceq 'codeagent.server.ready' -and
            [uint32]$ready.pid -eq $expectedPid -and
            $ready.auth.token -is [string] -and $ready.auth.token -cmatch '^[!-~]+\z' -and
            $ready.auth.scheme -ceq 'bearer' -and
            $ready.base_url -is [string] -and
            $ready.base_url -cmatch '^http://127\.0\.0\.1:([1-9][0-9]{0,4})\z' -and
            [int]$Matches[1] -le 65535
    } catch { $valid = $false }
    if (!$valid -or $legacy.HasExited) { throw 'Invalid or expired CodeAgent Core handshake.' }
    $port = [uint16]$Matches[1]
    Assert-CoreListener $port $expectedPid
    if ($legacy.HasExited) { throw 'Legacy Core exited before the status check.' }
    $token = [string]$ready.auth.token
    $baseUrl = [string]$ready.base_url

    $status = Get-CoreStatusCode ($baseUrl + '/api/v1/status') $token 'GET'
    if ($status -ne 200) {
        throw "Core status check failed with HTTP $status."
    }
    # The interactive TUI and SDK own product sign-in and application admission.
    # Some Core builds expose neither product route on the local service.
    $tuiStart = New-Object Diagnostics.ProcessStartInfo
    $tuiStart.FileName = $tui
    $tuiStart.WorkingDirectory = $workspacePath
    $tuiStart.UseShellExecute = $false
    foreach ($name in @(
        'CODEAGENT_BINARY_PATH',
        'CODEAGENT_DEV_SERVER_URL',
        'CODEAGENT_DEV_SERVER_DIR',
        'CODEAGENT_DEV_SERVER_TOKEN',
        'CODEAGENT_RESIDENT_BINARY_PATH',
        'CODEAGENT_RESIDENT_DATA_DIR',
        'CODEAGENT_AUTH_TOKEN',
        'CODEAGENT_SERVER_URL',
        'CODEAGENT_SERVER_WORKSPACE'
    )) {
        [void]$tuiStart.EnvironmentVariables.Remove($name)
    }
    $tuiStart.EnvironmentVariables['CODEAGENT_SERVER_URL'] = $baseUrl
    $tuiStart.EnvironmentVariables['CODEAGENT_AUTH_TOKEN'] = $token
    $tuiStart.EnvironmentVariables['CODEAGENT_SERVER_WORKSPACE'] = $workspacePath
    if ($legacy.HasExited) { throw 'Legacy Core exited during startup.' }
    $tuiProcess = [Diagnostics.Process]::Start($tuiStart)
    while (!$tuiProcess.WaitForExit(250)) {
        if ($legacy.HasExited) { throw 'Legacy Core exited while the TUI was active.' }
    }
    $exitCode = $tuiProcess.ExitCode
} finally {
    if ($tuiProcess) {
        try {
            if (!$tuiProcess.HasExited) { $tuiProcess.Kill(); [void]$tuiProcess.WaitForExit(5000) }
        } catch [InvalidOperationException] {
            # The TUI may have exited between HasExited and Kill.
        }
        $tuiProcess.Dispose()
    }
    $shutdownAccepted = $false
    if ($baseUrl -and $token -and !$legacy.HasExited) {
        try {
            Assert-CoreListener $port $expectedPid
            $shutdownAccepted = (Get-CoreStatusCode ($baseUrl + '/api/v1/server/shutdown') $token 'POST') -eq 202
        } catch { $shutdownAccepted = $false }
    }
    if (!$legacy.HasExited -and !($shutdownAccepted -and $legacy.WaitForExit(75000))) {
        $legacy.StandardInput.Close()
        if (!$legacy.WaitForExit(25000)) {
            $legacy.Kill()
            [void]$legacy.WaitForExit(5000)
        }
        if (!$exitCode) { $exitCode = 125 }
    }
    if (!$exitCode) { $exitCode = $legacy.ExitCode }
    $legacy.Dispose()
}
exit $exitCode
