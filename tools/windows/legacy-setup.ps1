# Run from an administrator-approved LocalSystem provisioning session.
# This script does not elevate itself or change the user's shell settings.
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$Runtime,
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory, ParameterSetName = 'Install')][ValidatePattern('^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$')][string]$CallerSid,
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$ProjectParent,
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$PowerShell,
    [Parameter(ParameterSetName = 'Install')][string]$Python,
    [Parameter(ParameterSetName = 'Install')][switch]$Git,
    [Parameter(ParameterSetName = 'Install')][switch]$UnlimitedWallTime,
    [Parameter(ParameterSetName = 'Install')][string]$CodeAgent,
    [Parameter(ParameterSetName = 'Install')][switch]$AgentService,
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

function Resolve-TrustedImage([string]$Path, [string]$FileName) {
    $value = Resolve-DirectPath $Path $false
    $trusted = [Environment]::GetFolderPath('ProgramFiles') + '\'
    if (![IO.Path]::GetFileName($value).Equals($FileName, 'OrdinalIgnoreCase') -or
        !$value.StartsWith($trusted, 'OrdinalIgnoreCase')) {
        throw "Install $FileName under the administrator-controlled Program Files directory."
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
    $allowed = @('hypershell.exe', 'installation-v1', 'registration-v1', 'worker-dpapi-v1', 'runs')
    foreach ($entry in Get-ChildItem -LiteralPath $root -Force) {
        if ($entry.Name -notin $allowed -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected Legacy installation entry; refusing destructive cleanup.'
        }
    }
    Stop-Service -Name $name
    $report = & $exe '__legacy-provision' 'uninstall-check'
    if ($LASTEXITCODE -ne 0) { throw 'Legacy recovery or service shutdown is incomplete.' }
    $bound = $report | ConvertFrom-Json
    $worker = Get-LocalUser -Name $bound.account
    if ($worker.SID.Value -ne $bound.sid -or
        $worker.Description -ne 'HyperShell dedicated Legacy worker') {
        throw 'Refusing to remove an unrecognized worker account.'
    }
    Invoke-Sc @('delete', $name)
    Wait-ServiceRemoved
    Remove-LocalUser -SID $worker.SID
    Remove-ExactDirectories @((Join-Path $root 'runs'))
    foreach ($leaf in $allowed | Where-Object { $_ -ne 'runs' }) {
        Remove-Item -LiteralPath (Join-Path $root $leaf) -Force
    }
    Remove-ExactDirectories @($root, $parent)
    return
}

if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $parent)) {
    throw 'A Legacy service or installation path already exists; nothing changed.'
}
$approved = [Security.Principal.SecurityIdentifier]::new($CallerSid)
if (!$approved.IsAccountSid() -or $approved.Value -cne $CallerSid) { throw 'Expected the approved account SID.' }
$workspace = Resolve-DirectPath $ProjectParent $true
if ([IO.Path]::GetPathRoot($workspace) -ne [IO.Path]::GetPathRoot($parent)) {
    throw 'Choose a project parent on the fixed NTFS volume that contains ProgramData.'
}
if ($workspace.TrimEnd('\') -eq [IO.Path]::GetPathRoot($workspace).TrimEnd('\')) {
    throw 'Scope must be a dedicated project parent, not a drive root.'
}
$systemPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$shell = Resolve-DirectPath $PowerShell $false
if (!$shell.Equals((Resolve-DirectPath $systemPowerShell $false), 'OrdinalIgnoreCase')) {
    $powerShellRoot = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell') + '\'
    if (!$shell.StartsWith($powerShellRoot, 'OrdinalIgnoreCase') -or
        $shell.Substring($powerShellRoot.Length) -notmatch '^[^\\]+\\pwsh\.exe$') {
        throw 'PowerShell must be the system image or a machine-wide install under Program Files.'
    }
}
$pythonImage = if ($Python) { Resolve-TrustedImage $Python 'python.exe' } else { $null }
if ($AgentService -xor [bool]$CodeAgent) {
    throw 'Registering a Legacy Core requires both -CodeAgent and -AgentService.'
}
$codeAgentImage = $null
if ($CodeAgent) {
    $codeAgentImage = Resolve-DirectPath $CodeAgent $false
    if (![IO.Path]::GetFileName($codeAgentImage).Equals('codeagent.exe', 'OrdinalIgnoreCase')) {
        throw 'Legacy Core registration requires an absolute codeagent.exe path.'
    }
    $workspacePrefix = $workspace.TrimEnd('\') + '\'
    if ($codeAgentImage.StartsWith($workspacePrefix, 'OrdinalIgnoreCase') -or
        $codeAgentImage.Equals($workspace, 'OrdinalIgnoreCase')) {
        throw 'Do not register a Core image from the writable project tree.'
    }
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

    # Quote a short, fixed argument vector. Resolved paths reject quotes and
    # are file or non-root directory operands, never executable commands.
    $arg = @('__legacy-provision', 'prepare', $worker.Name, $worker.SID.Value,
             $approved.Value, $workspace.TrimEnd('\'), $shell)
    if ($pythonImage) { $arg += $pythonImage }
    if ($Git) { $arg += '--git' }
    if ($codeAgentImage) { $arg += @('--codeagent', $codeAgentImage) }
    if ($AgentService) { $arg += '--agent-service' }
    if ($UnlimitedWallTime) { $arg += '--unlimited-wall-time' }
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
        if (!$process.WaitForExit(15000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Legacy registration timed out.'
        }
        if ($process.ExitCode -ne 0) {
            $detail = $nativeError.GetAwaiter().GetResult().Trim()
            if (!$detail) { $detail = '(no stderr from the registration process)' }
            if ($detail.Length -gt 4096) { $detail = $detail.Substring(0, 4096) }
            $hex = $process.ExitCode.ToString('X8')
            throw "Legacy registration failed (exit $($process.ExitCode), 0x$hex): $detail"
        }
    } finally { $process.Dispose() }

    [void](New-Service -Name $name -BinaryPathName ('"' + $exe + '" __legacy-service') `
        -DisplayName 'HyperShell Windows Legacy' -StartupType Manual)
    $serviceCreated = $true
    Start-Service -Name $name
    if ($AgentService) {
        Write-Output 'HyperShell Legacy installed. Use the windows-legacy-core profile as the approved caller.'
    } elseif ($UnlimitedWallTime) {
        Write-Output 'HyperShell Legacy installed. Use a copy of windows-legacy with only wall_time changed to "unlimited".'
    } else {
        Write-Output 'HyperShell Legacy installed. Use the explicit windows-legacy profile as the approved caller.'
    }
    Write-Output ("Registered worker: {0} ({1})" -f $worker.Name, $worker.SID.Value)
    Write-Output ("Registered PowerShell: {0}" -f $shell)
    if ($codeAgentImage) {
        Write-Output ("Registered CodeAgent Core: {0}" -f $codeAgentImage)
    }
    Write-Warning 'Before running Legacy workloads, have the policy administrator verify that this worker SID has SeInteractiveLogonRight and is not covered by SeDenyInteractiveLogonRight in effective policy.'

    Write-Warning 'Give the agent exclusive use of the workspace until its tasks and permission cleanup finish. Pause writes, moves, replacements, and permission changes from host editors, Git, and sync tools. Allowed deletions affect the host files.'
} catch {
    $failure = $_
    if ($serviceCreated) {
        # Preserve all bindings if the live service cannot be stopped or its
        # journals cannot certify a clean uninstall.
        & $PSCommandPath -Remove
    } else {
        if ($worker) { Remove-LocalUser -SID $worker.SID }
        if ($created -contains $root) {
            foreach ($leaf in 'hypershell.exe', 'installation-v1', 'registration-v1', 'worker-dpapi-v1') {
                $file = Join-Path $root $leaf
                if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
            }
        }
        Remove-ExactDirectories $created
    }
    throw $failure
} finally {
    $generator.Dispose()
    [Array]::Clear($random, 0, $random.Length)
    if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($secure) { $secure.Dispose() }
}
