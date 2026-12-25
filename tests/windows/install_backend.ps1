# Load the installer's functions by installing the CI artifacts, including the SDK.
param([string]$Dist = 'dist')
$ErrorActionPreference = 'Stop'
$archive = Get-ChildItem -LiteralPath $Dist -Filter 'hypershell-*-windows-x86_64.zip'
if ($archive.Count -ne 1 -or $archive.Name -notmatch '^hypershell-(.+)-windows-x86_64\.zip$') { throw 'Expected one CLI archive' }
$tag = "v$($Matches[1])"
$hash = (Get-FileHash -LiteralPath $archive.FullName).Hash
$fixture = Join-Path $env:TEMP ("hs-backend-" + [guid]::NewGuid())
function Invoke-WebRequest($Uri, $OutFile) {
    $name = Split-Path -Leaf $OutFile
    if ($Uri -notlike "*/$tag/$name") { throw "Unexpected download: $Uri" }
    Copy-Item -LiteralPath (Join-Path $Dist $name) -Destination $OutFile
}
try {
    . "$PSScriptRoot\..\..\packaging\install.ps1" -Version $tag -InstallDir $fixture -VenvDir "$fixture\venv" -SkipSandbox
    if ($Version -cne $tag -or $archiveHash -ne $hash) { throw 'SDK install changed the release tag or digest' }
} finally {
    Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
}

function Start-Sleep { }
function Invoke-MxcProbe {
    $script:calls++
    if ($calls -le $timeouts) { throw 'timeout' }
    return $response
}
function Expect-Failure([scriptblock]$Action, [string]$Reason) {
    try { & $Action }
    catch { if ($_.Exception.Message.Contains($Reason)) { return }; throw }
    throw "Expected failure containing $Reason"
}
$present = '{"scope":"probe_only","backend":"windows.mxc","probe":{"blockers":[],"details":{"psec_api_present":true}}}'
$absent = $present.Replace('true','false').Replace('[]','["PSEC unavailable"]')
$timeouts = 2
$calls = 0
$response = $present
if ((Get-SandboxBackend cli) -ne 'MXC' -or $calls -ne 3) { throw 'Retry failed' }
$timeouts = 0
foreach ($response in @('broken', '{}', "[$absent]", $present.Replace('true','false'),
                        $absent.Replace('false','"false"'), $absent.Replace('false','true'))) {
    $calls = 0
    Expect-Failure { Get-SandboxBackend cli } 'after three attempts'
    if ($calls -ne 3) { throw 'Unexpected probe count' }
}
# Use the actual command verifier with a local stand-in for the sandbox process.
function Get-Service { if ($modeUnderTest -ne 'Install') { return @{Status='Running'} } }
function Get-LocalUser($SID) {
    if ($SID.Value -ne $workerSid) { throw 'Wrong worker SID' }
    $script:verified++
    return @{ Enabled=$true; Description='HyperShell dedicated Legacy worker' }
}
function FakeRuntime {
    cmd.exe /d /c exit 0
    $dir = $args[4]
    $nonce = (Split-Path -Leaf $dir).Substring('verify-'.Length)
    if ($args[2] -eq 'default') { return $nonce }
    if ((Split-Path -Parent $dir) -ne $work.FullName) { throw 'Expected installer workspace' }
    if ($outcome -ne 'Ready') { cmd.exe /d /c exit 125; return $outcome }
    return "$nonce-$workerSid"
}
function Start-Process {
    if ($args -notcontains 'RunAs' -or !($args -match " '$([regex]::Escape($tag))' S-1-5-21-\d+-\d+-\d+-\d+ $modeUnderTest $hash")) {
        throw 'Unexpected deployment'
    }
    $script:outcome = 'Ready'
    $script:deployments++
    return @{ExitCode=$adminExit}
}
$workerSid = 'S-1-5-21-1-1-1-1973'
$verified = $deployments = 0
$work = Get-Item -LiteralPath $env:TEMP
$response = $present
Install-WindowsSandbox FakeRuntime $archiveHash $archive.FullName
$response = $absent
$modeUnderTest = 'Reuse'
$outcome = 'Ready'
Install-WindowsSandbox FakeRuntime $archiveHash $archive.FullName
$outcome = 'unrelated error'
Expect-Failure { Install-WindowsSandbox FakeRuntime $archiveHash $archive.FullName } 'unrelated error'
# A pre-Legacy release must fail before Start-Process can request UAC.
$old = Join-Path $env:TEMP ("hs-old-" + [guid]::NewGuid() + ".zip")
Add-Type -AssemblyName System.IO.Compression.FileSystem
try {
    $legacyFree = [IO.Compression.ZipFile]::Open($old, [IO.Compression.ZipArchiveMode]::Create)
    try { [void]$legacyFree.CreateEntry('hypershell.exe') }
    finally { $legacyFree.Dispose() }
    $modeUnderTest = 'Install'
    Expect-Failure { Install-WindowsSandbox FakeRuntime $archiveHash $old } 'does not support automatic Legacy setup'
    if ($deployments -ne 0) { throw 'An unsupported release requested elevation' }
} finally {
    Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
}
$adminExit = 85
$modeUnderTest = 'Reinstall'
$outcome = '[HS_WORKER_LOGON_DENIED]'
Expect-Failure { Install-WindowsSandbox FakeRuntime $archiveHash $archive.FullName } '1385'
$adminExit = 0
foreach ($modeUnderTest in 'Install','Reinstall') {
    $outcome = '[HS_WORKER_LOGON_DENIED]'
    Install-WindowsSandbox FakeRuntime $archiveHash $archive.FullName
}
if ($deployments -ne 3 -or $verified -ne 3) { throw 'Unexpected deployment or verification count' }
Write-Host 'Windows installer backend tests passed'
