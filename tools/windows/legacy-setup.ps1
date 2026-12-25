# Run from an administrator-approved LocalSystem provisioning session.
# This script does not elevate itself or change the user's shell settings.
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$Runtime,
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory, ParameterSetName = 'Deploy')][ValidateSet('Install','Reinstall')][string]$Deploy,
    [Parameter(Mandatory, ParameterSetName = 'Deploy')]
    [Parameter(Mandatory, ParameterSetName = 'Install')][ValidatePattern('^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$')][string]$CallerSid,
    [Parameter(ParameterSetName = 'Install')][switch]$GrantWorkerInteractiveLogon,
    [Parameter(ParameterSetName = 'Install')][switch]$AllowDomainCaller,
    [Parameter(ParameterSetName = 'Remove')][string]$ExpectedCallerSid,
    [Parameter(Mandatory, ParameterSetName = 'Remove')][switch]$Remove
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$name = 'HyperShellLegacy'
$parent = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperShell'
$root = Join-Path $parent 'Legacy'
$exe = Join-Path $root 'hypershell.exe'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$protected = 'O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
    throw 'Legacy setup requires a trusted LocalSystem provisioning session.'
}

function New-ProtectedDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { throw "Refusing to use an existing directory: $Path" }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($protected)
    $created = [IO.Directory]::CreateDirectory($Path, $acl)
    if (($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-Acl -LiteralPath $Path).Sddl -ne $protected) {
        throw 'Legacy setup could not establish its private installation directory.'
    }
}

function Resolve-DirectPath([string]$Path, [bool]$Directory) {
    if ($Path -notmatch '^[a-zA-Z]:\\' -or $Path.Contains('"')) {
        throw 'Use an absolute path on a local drive.'
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory) { throw 'Incorrect path type.' }
    $value = $item.FullName
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Legacy setup does not accept reparse points.'
        }
        $up = [IO.Path]::GetDirectoryName($item.FullName)
        $item = if ($up) { Get-Item -LiteralPath $up -Force } else { $null }
    }
    return $value
}

function Invoke-Sc([string[]]$Arguments) {
    & $sc @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw ('Service Control Manager rejected: ' + $Arguments[0]) }
}

function Wait-ServiceRemoved {
    for ($i = 0; $i -lt 50; $i++) {
        if (!(Get-Service -Name $name -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Milliseconds 100
    }
    throw 'Legacy service deletion is still pending. Installation records were preserved.'
}

function Remove-ExactDirectories([string[]]$Directories) {
    foreach ($dir in $Directories) { [IO.Directory]::Delete($dir, $false) }
}

function Revoke-WorkerLogon {
    $receipt = Join-Path $root 'worker-logon-grant'
    if (Test-Path -LiteralPath $receipt) {
        & $exe '__legacy-provision' 'revoke-logon' $worker.Name $worker.SID.Value
        if ($LASTEXITCODE) { throw 'Failed to revoke worker logon. Keep the grant receipt for review.' }
        Remove-Item -LiteralPath $receipt -Force
    }
}

if ($Remove) {
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
    $expected = '"' + $exe + '" __legacy-service'
    if (!$service -or $service.PathName -ne $expected -or $service.StartName -ne 'LocalSystem') {
        throw 'Refusing to remove a service that is not this Legacy installation.'
    }
    [void](Resolve-DirectPath $exe $false)
    if ((Get-Acl -LiteralPath $root).Sddl -ne $protected) {
        throw 'Unexpected Legacy installation directory security.'
    }
    $allowed = @('hypershell.exe', 'installation-v2', 'worker-dpapi-v1', 'worker-logon-grant', 'runs')
    foreach ($entry in Get-ChildItem -LiteralPath $root -Force) {
        if ($entry.Name -notin $allowed -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected Legacy installation entry; refusing destructive cleanup.'
        }
    }
    try {
        Stop-Service -Name $name
        $report = & $exe '__legacy-provision' 'uninstall-check'
        if ($LASTEXITCODE -ne 0) { throw 'Legacy recovery or service shutdown is incomplete.' }
        $bound = $report | ConvertFrom-Json
        $worker = Get-LocalUser -Name $bound.account
        if ($worker.SID.Value -ne $bound.sid -or
            $worker.Description -ne 'HyperShell dedicated Legacy worker') {
            throw 'Refusing to remove an unrecognized worker account.'
        }
        if ($ExpectedCallerSid -and $bound.caller -cne $ExpectedCallerSid) {
            throw 'Refusing to replace another caller installation.'
        }
        Revoke-WorkerLogon
    } catch {
        if ($service.State -eq 'Running') {
            try { Start-Service -Name $name }
            catch { Write-Warning "Could not restart the previous service. $_" }
        }
        throw
    }
    Invoke-Sc @('delete', $name)
    Wait-ServiceRemoved
    Remove-LocalUser -SID $worker.SID
    Remove-ExactDirectories @((Join-Path $root 'runs'))
    foreach ($leaf in $allowed | Where-Object { $_ -notin 'runs','worker-logon-grant' }) {
        Remove-Item -LiteralPath (Join-Path $root $leaf) -Force
    }
    Remove-ExactDirectories @($root, $parent)
    return
}

$role = (Get-CimInstance -ClassName Win32_ComputerSystem -Property DomainRole).DomainRole
if ($null -eq $role) { throw 'Cannot determine the machine domain role.' }
if ($role -ge 4) { throw 'Legacy requires a local worker and cannot be installed on a domain controller.' }
# Automatic setup runs from the administrator-only verified release stage.
if ($Deploy) {
    $image = Join-Path $PSScriptRoot 'hypershell.exe'
    $workspace = Join-Path $env:SystemDrive 'HSADWork'
    $created = $false
    try {
        $hash = (Get-FileHash -LiteralPath $image).Hash
        if ($Deploy -eq 'Reinstall') {
            & $image '__legacy-provision' 'check-caller' $CallerSid
            if ($LASTEXITCODE) { throw 'Caller preflight failed. Existing installation retained.' }
        }
        if (Test-Path -LiteralPath $workspace) {
            $item = Get-Item -Force -LiteralPath $workspace
            if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unsafe Legacy project parent.'
            }
        } else {
            $acl = New-Object Security.AccessControl.DirectorySecurity
            $acl.SetSecurityDescriptorSddlForm("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$CallerSid)")
            [void][IO.Directory]::CreateDirectory($workspace, $acl)
            $created = $true
        }
        if ($Deploy -eq 'Reinstall') { & $PSCommandPath -Remove -ExpectedCallerSid $CallerSid }
        & $PSCommandPath -Runtime $image -Sha256 $hash -CallerSid $CallerSid `
            -AllowDomainCaller -GrantWorkerInteractiveLogon
        'OK' | Set-Content -LiteralPath "$PSScriptRoot\done"
    } catch {
        $failure = $_
        if ($created) {
            try { [IO.Directory]::Delete($workspace, $false) }
            catch { Write-Warning 'Inspect the new HSADWork directory.' }
        }
        $failure.Exception.Message | Set-Content -LiteralPath "$PSScriptRoot\failure.txt" -Encoding UTF8
        if ($failure.Exception.Data['WorkerLogonDenied']) { exit 85 }
        exit 1
    }
    return
}

if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $parent)) {
    throw 'A Legacy service or installation path already exists; nothing changed.'
}
$image = [IO.File]::ReadAllBytes((Resolve-DirectPath $Runtime $false))
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $expectedHash = ([BitConverter]::ToString($hasher.ComputeHash($image))).Replace('-', '')
    if ($expectedHash -ne $Sha256) { throw 'HyperShell runtime SHA-256 mismatch.' }
} finally { $hasher.Dispose() }

$random = New-Object byte[] 36
$generator = [Security.Cryptography.RandomNumberGenerator]::Create()
$secure = $null
$bytes = $null
$worker = $null
$created = @()
$serviceCreated = $false
try {
    foreach ($new in @($parent, $root, (Join-Path $root 'runs'))) {
        New-ProtectedDirectory $new
        $created = @($new) + $created
    }
    $file = [IO.File]::Open($exe, 'CreateNew', 'Write', 'None')
    try { $file.Write($image, 0, $image.Length); $file.Flush($true) } finally { $file.Dispose() }
    $generator.GetBytes($random)
    $bytes = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($random) + 'Q!x7')
    $secure = New-Object Security.SecureString
    foreach ($value in $bytes) { $secure.AppendChar([char]$value) }
    $secure.MakeReadOnly()
    $workerName = 'hsl' + [Guid]::NewGuid().ToString('N').Substring(0, 16)
    $worker = New-LocalUser -Name $workerName -Password $secure -PasswordNeverExpires `
        -UserMayNotChangePassword -Description 'HyperShell dedicated Legacy worker'
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $worker

    # Fixed literals and validated SID operands.
    $arg = @('__legacy-provision', 'prepare', $worker.Name, $worker.SID.Value, $CallerSid)
    if ($GrantWorkerInteractiveLogon) { $arg += '--grant-logon' }
    if ($AllowDomainCaller) { $arg += '--domain-caller' }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $exe
    $start.Arguments = ($arg | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $nativeError = $process.StandardError.ReadToEndAsync()
        $stream = $process.StandardInput.BaseStream
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Close() }
        # Allow time for bounded domain lookup retries and the local worker login.
        if (!$process.WaitForExit(60000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Legacy provisioning timed out.'
        }
        if ($process.ExitCode -ne 0) {
            $detail = $nativeError.GetAwaiter().GetResult().Trim()
            if (!$detail) { $detail = '(no stderr from the registration process)' }
            if ($detail.Length -gt 4096) { $detail = $detail.Substring(0, 4096) }
            $hex = $process.ExitCode.ToString('X8')
            $failure = [Exception]::new("Legacy provisioning failed (exit $($process.ExitCode), 0x$hex): $detail")
            $failure.Data['WorkerLogonDenied'] = $detail.Contains('[HS_WORKER_LOGON_DENIED]')
            throw $failure
        }
    } finally { $process.Dispose() }

    [void](New-Service -Name $name -BinaryPathName ('"' + $exe + '" __legacy-service') `
        -DisplayName 'HyperShell Windows Legacy' -StartupType Manual)
    $serviceCreated = $true
    Start-Service -Name $name
    Write-Output 'HyperShell Legacy installed. Use --profile windows-legacy or a compatible profile.'
    Write-Output ("Registered worker: {0} ({1})" -f $worker.Name, $worker.SID.Value)

    if (Test-Path (Join-Path $root 'worker-logon-grant')) {
        Write-Output 'Granted SeInteractiveLogonRight to the new Legacy worker only.'
    }
    Write-Output 'Legacy worker interactive logon verified.'

    Write-Warning 'Give the agent exclusive use of the workspace until its tasks and permission cleanup finish. Pause writes, moves, replacements, and permission changes from host editors, Git, and sync tools. Allowed deletions affect the host files.'
} catch {
    $failure = $_
    try {
        if ($serviceCreated) {
            # Preserve all bindings if the live service cannot be stopped or its
            # journals cannot certify a clean uninstall.
            & $PSCommandPath -Remove
        } else {
            if ($worker -and ($created -contains $root)) { Revoke-WorkerLogon }
            if ($worker) { Remove-LocalUser -SID $worker.SID }
            if ($created -contains $root) {
                foreach ($leaf in 'hypershell.exe', 'installation-v2', 'worker-dpapi-v1', 'worker-logon-grant') {
                    $file = Join-Path $root $leaf
                    if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
                }
            }
            Remove-ExactDirectories $created
        }
    } catch { Write-Warning "Legacy rollback incomplete. $_" }
    throw $failure
} finally {
    $generator.Dispose()
    [Array]::Clear($random, 0, $random.Length)
    if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($secure) { $secure.Dispose() }
}
