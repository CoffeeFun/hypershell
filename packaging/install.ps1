# Hypershell installer for Windows (x64). Linux/macOS: packaging/install.sh.
#
# Download and run:
#   irm https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.ps1 | iex
#
# Or from a downloaded copy:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Version v0.2.0]
#       [-VenvDir .\.venv] [-SkipSdk] [-SdkOnly] [-InstallDir DIR] [-AddPath] [-SkipSandbox]
#
# Every downloaded file is verified against the release's SHA256SUMS before
# anything is extracted or executed.

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$VenvDir = ".\.venv",
    [switch]$SkipSdk,
    [switch]$SdkOnly,
    [string]$InstallDir = "",
    [switch]$AddPath,
    [switch]$SkipSandbox
)

$ErrorActionPreference = 'Stop'
$repo = 'openeuler/hypershell'
# HYPERSHELL_DOWNLOAD_BASE overrides the package download root (CI serves
# freshly built artifacts in the release layout from a local HTTP server).
$downloadBase = if ($env:HYPERSHELL_DOWNLOAD_BASE) { $env:HYPERSHELL_DOWNLOAD_BASE } else { "https://gitcode.com/$repo/releases/download" }
$apiUrl = "https://api.gitcode.com/api/v5/repos/$repo/releases"

function Fail([string]$Message) { throw "install.ps1: $Message" }
function Note([string]$Message) { Write-Host "install.ps1: $Message" }

function Invoke-MxcProbe([string]$Runtime) {
    $proc = New-Object Diagnostics.Process
    try {
        $proc.StartInfo.FileName = $Runtime
        $proc.StartInfo.Arguments = 'check --probe-only --json'
        $proc.StartInfo.UseShellExecute = $false
        $proc.StartInfo.RedirectStandardOutput = $true
        [void]$proc.Start()
        $output = $proc.StandardOutput.ReadToEndAsync()
        if (!$proc.WaitForExit(15000)) {
            $proc.Kill()
            throw 'MXC probe timed out'
        }
        if ($proc.ExitCode -ne 0) { throw "MXC probe exited $($proc.ExitCode)" }
        return $output.GetAwaiter().GetResult()
    } finally { $proc.Dispose() }
}

function Get-SandboxBackend([string]$Runtime) {
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $json = Invoke-MxcProbe $Runtime
            if (!$json.TrimStart().StartsWith('{')) { throw 'Expected an MXC probe object' }
            $result = ConvertFrom-Json -InputObject $json
            $psec = $result.probe.details.psec_api_present
            if ($result.scope -cne 'probe_only' -or $result.backend -cne 'windows.mxc' -or
                $psec -isnot [bool] -or $result.probe.blockers -isnot [array]) {
                throw 'Malformed MXC probe result'
            }
            if (!$psec -and $result.probe.blockers.Count -eq 1 -and
                $result.probe.blockers[0] -is [string] -and $result.probe.blockers[0].Length) { return 'Legacy' }
            if (!$psec) { throw 'Inconsistent MXC availability' }
            if ($result.probe.blockers.Count) { throw 'MXC probe reported unexpected blockers' }
            return 'MXC'
        } catch {
            if ($attempt -eq 3) { Fail "cannot determine MXC availability after three attempts. $($_.Exception.Message)" }
            Write-Warning "MXC probe attempt $attempt failed. Retrying."
            Start-Sleep -Seconds 1
        }
    }
}

function Test-SandboxCommand([string]$Runtime, [string]$Backend) {
    $legacy = $Backend -eq 'Legacy'
    # Manual Legacy installations may not have an installer-created workspace.
    $parent = Join-Path $env:SystemDrive 'HSADWork'
    if (!$legacy -or !(Test-Path -LiteralPath $parent)) { $parent = $work.FullName }
    $item = Get-Item -LiteralPath $parent -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Fail 'unsafe test workspace parent'
    }
    $nonce = [guid]::NewGuid().ToString('N')
    $dir = Join-Path $parent "verify-$nonce"
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $system = if ([Environment]::Is64BitProcess) { [Environment]::SystemDirectory } else { "$env:SystemRoot\System32" }
        if ($legacy) {
            # Elevated shells otherwise create workspaces owned by Administrators.
            $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl = Get-Acl -LiteralPath $dir
            if (!$acl.GetOwner([Security.Principal.SecurityIdentifier]).Equals($me)) {
                $acl.SetOwner($me)
                Set-Acl -LiteralPath $dir -AclObject $acl
            }
            $command = "'$nonce-'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"
            $argv = @('run','--profile','windows-legacy','--workspace',$dir,'--',
                      "$system\WindowsPowerShell\v1.0\powershell.exe",'-NoProfile','-Command',$command)
        } else {
            $argv = @('run','--profile','default','--workspace',$dir,'--',"$system\cmd.exe",'/d','/c','echo',$nonce)
        }
        $ErrorActionPreference = 'Continue'
        $output = @(& $Runtime @argv 2>&1)
        $status = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($status -ne 0) {
            $detail = $output -join ' '
            if ($legacy -and $status -eq 125 -and $detail.Contains('[HS_WORKER_LOGON_DENIED]')) {
                return 'LogonDenied'
            }
            Fail "$Backend command failed ($status). $detail"
        }
        if ($output.Count -ne 1) { Fail 'unexpected verification output' }
        if ($legacy) {
            if ("$($output[0])" -notmatch "^$nonce-(S-1-5-21-\d+-\d+-\d+-\d+)$" -or $Matches[1] -eq $me.Value) {
                Fail 'Legacy command did not return a distinct worker SID'
            }
            $worker = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($Matches[1]))
            if (!$worker.Enabled -or $worker.Description -ne 'HyperShell dedicated Legacy worker') {
                Fail 'unexpected Legacy worker'
            }
        } elseif ("$($output[0])".Trim() -cne $nonce) { Fail 'invalid MXC verification response' }
        return 'Ready'
    } finally {
        try { [IO.Directory]::Delete($dir, $false) }
        catch { Write-Warning "Verification directory retained: $dir" }
    }
}

# This block runs in a fresh elevated Windows PowerShell. Never execute the
# user-writable CLI or a script from the caller's download directory as SYSTEM.
function Invoke-LegacyDeployment([string]$Tag, [string]$Caller, [string]$Mode, [string]$Digest) {
    $ErrorActionPreference = 'Stop'
    $env:PSModulePath = "$PSHOME\Modules"
    $name = 'HSAD-' + [guid]::NewGuid().ToString('N')
    $stage = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
    $registered = $false
    $result = 2
    try {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($stage, $acl)
        $base = "https://gitcode.com/openeuler/hypershell/releases/download/$Tag"
        $archive = "hypershell-$($Tag.TrimStart('v'))-windows-x86_64.zip"
        $sums = Join-Path $stage 'SHA256SUMS.windows'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.windows" -OutFile $sums
        $record = Get-Content $sums | Where-Object { $_ -match "^$Digest\s+(?:dist[/\\])?$([regex]::Escape($archive))$" }
        if (!$record) { throw 'Release checksum was not confirmed by the elevated installer.' }
        $file = Join-Path $stage $archive
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $file
        if ((Get-FileHash -LiteralPath $file).Hash -ne $Digest) { throw 'Elevated archive checksum mismatch.' }
        Expand-Archive -LiteralPath $file -DestinationPath $stage
        foreach ($leaf in 'hypershell.exe','legacy-setup.ps1') {
            if (!(Test-Path -LiteralPath "$stage\$leaf" -PathType Leaf)) { throw "Release missing $leaf" }
        }
        $result = 3
        $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $stage + '\legacy-setup.ps1" -CallerSid ' + $Caller + ' -Deploy ' + $Mode
        $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument $arguments
        Register-ScheduledTask -TaskName $name -Action $action -User SYSTEM -RunLevel Highest | Out-Null
        $registered = $true
        Start-ScheduledTask -TaskName $name
        for ($i = 0; $i -lt 180; $i++) {
            Start-Sleep 1
            $task = Get-ScheduledTask -TaskName $name -TaskPath '\'
            $info = Get-ScheduledTaskInfo -InputObject $task
            if ($task.State -eq 'Ready' -and $info.LastTaskResult -ne 267011) { break }
        }
        $result = 4
        if ($info.LastTaskResult -eq 85) { $result = 85 }
        if (Test-Path "$stage\failure.txt") { throw (Get-Content "$stage\failure.txt" -Raw) }
        if ($i -eq 180 -or $info.LastTaskResult -ne 0 -or !(Test-Path "$stage\done") -or (Get-Content "$stage\done") -ne 'OK') {
            throw "Legacy provisioning failed or timed out. Task result $($info.LastTaskResult)"
        }
        $result = 0
    } catch {
        Write-Host $_.Exception.Message -ForegroundColor Red
    } finally {
        try {
            if ($registered) {
                $task = Get-ScheduledTask -TaskName $name -TaskPath '\'
                if ($task.State -notin 'Ready','Disabled') { throw 'Provisioning task still active' }
                Unregister-ScheduledTask -InputObject $task -Confirm:$false
            }
            if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
        } catch {
            Write-Warning "Inspect task and staging directory $name. $_"
            if ($result -eq 0) { $result = 10 }
        }
    }
    exit $result
}

function Install-WindowsSandbox([string]$Runtime, [string]$ArchiveHash, [string]$Archive) {
    $backend = Get-SandboxBackend $Runtime
    Note "selected $backend"
    if ($backend -eq 'MXC') {
        [void](Test-SandboxCommand $Runtime 'MXC')
        Note 'MXC execution verified'
        return
    }
    if (![Environment]::Is64BitProcess) { Fail 'Run 64-bit PowerShell to provision or verify Legacy.' }
    $service = Get-Service HyperShellLegacy -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Running') { Fail 'Legacy service is stopped. Start it before verification.' }
        $status = Test-SandboxCommand $Runtime 'Legacy'
        if ($status -eq 'Ready') { Note 'existing Legacy installation verified'; return }
        if ($status -ne 'LogonDenied') { Fail 'Unknown Legacy verification result' }
    }
    $mode = if ($service) { 'Reinstall' } else { 'Install' }
    if ($env:HYPERSHELL_DOWNLOAD_BASE) { Fail 'Automatic SYSTEM provisioning requires the official release source.' }
    $caller = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($Version -cnotmatch '\Av?[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?\z' -or
        $caller -notmatch '\AS-1-5-21-\d+-\d+-\d+-\d+\z' -or $ArchiveHash -notmatch '\A[a-f0-9]{64}\z') {
        Fail 'invalid release or caller for Legacy deployment'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $release = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        if (!$release.GetEntry('legacy-setup.ps1')) {
            Fail "release $Version does not support automatic Legacy setup. Use a newer release that includes legacy-setup.ps1, or use -SkipSandbox to install without sandbox setup."
        }
    } finally {
        $release.Dispose()
    }
    Note "$mode Legacy for $caller. Administrator approval permits granting Allow log on locally only to the new worker if required. Deny policy is preserved."
    if ($mode -eq 'Reinstall') { Note 'The previous service and worker will be removed. The new worker will have a different SID.' }
    Note 'Legacy inherits system DNS and is not an offline boundary.'
    $script = (Get-Command Invoke-LegacyDeployment -CommandType Function).ScriptBlock.ToString()
    $cmd = '& {' + $script + " } '$Version' " + $caller + ' ' + $mode + ' ' + $ArchiveHash
    $system = [Environment]::SystemDirectory
    $argsText = '-NoProfile -NonInteractive -Command "' + $cmd.Replace('"','\"') + '"'
    $admin = Start-Process -FilePath "$system\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -WorkingDirectory $system -ArgumentList $argsText -Wait -PassThru
    switch ($admin.ExitCode) {
        0 { }
        2 { Fail 'Could not stage or verify the official Legacy release. Check download access and archive contents.' }
        3 { Fail 'Could not run the LocalSystem provisioning task. Check Task Scheduler and administrator permissions.' }
        4 { Fail 'Legacy setup failed. Check caller resolution, project permissions and existing installation records.' }
        10 { Write-Warning 'Legacy installed. Temporary task or staging cleanup needs attention.' }
        85 { Fail 'Legacy worker logon denied (1385). Check effective allow and deny policies.' }
        default { Fail "Legacy administrator step failed ($($admin.ExitCode))" }
    }
    if ((Test-SandboxCommand $Runtime 'Legacy') -ne 'Ready') { Fail 'Legacy verification failed (1385)' }
    Note 'Legacy execution verified. Use --profile windows-legacy or a compatible custom profile.'
}

if (-not $Version) {
    $releases = Invoke-RestMethod -Uri $apiUrl -UseBasicParsing
    if (-not $releases -or $releases.Count -lt 1) { Fail "no release found at $apiUrl" }
    # Prefer the newest stable release; fall back to the newest pre-release.
    $stable = $releases | Where-Object { -not $_.prerelease } | Select-Object -First 1
    $chosen = if ($stable) { $stable } else { $releases[0] }
    if ($chosen.prerelease) {
        Write-Warning "install.ps1: only pre-release versions exist; installing $($chosen.tag_name)"
    }
    $Version = $chosen.tag_name
}
$versionNumber = $Version.TrimStart('v')
Note "installing release $Version"

# Query the native processor through WMI (Architecture 9 = x64, 12 = ARM64).
# This works across process bitness and avoids PSReadLine's overlapping
# RuntimeInformation type in interactive Windows PowerShell 5.1.
$processor = Get-CimInstance -ClassName Win32_Processor -Property Architecture | Select-Object -First 1
if (-not [System.Environment]::Is64BitOperatingSystem -or $processor.Architecture -ne 9) {
    Fail "this installer targets x64 Windows (processor architecture: $($processor.Architecture), 64-bit OS: $([System.Environment]::Is64BitOperatingSystem))"
}
if (-not [System.Environment]::Is64BitProcess) {
    Note "running in 32-bit PowerShell; the artifacts are x64"
}

$work = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("hypershell-install-" + [guid]::NewGuid().ToString('N')))
try {
    function Save-File([string]$Name) {
        $destination = Join-Path $work $Name
        Note "downloading $Name"
        Invoke-WebRequest -Uri "$downloadBase/$Version/$Name" -OutFile $destination -UseBasicParsing
        return $destination
    }

    function Assert-Checksum([string]$File, [string]$SumsFile) {
        $name = [System.IO.Path]::GetFileName($File)
        $expected = $null
        foreach ($line in Get-Content -LiteralPath $SumsFile) {
            # Split only once so spaces within a filename remain significant.
            $hash, $path = $line.Trim() -split '\s+', 2
            if ($hash -notmatch '^[0-9a-f]{64}$' -or -not $path) { continue }
            if ([System.IO.Path]::GetFileName($path) -eq $name) {
                $expected = $hash
                break
            }
        }
        if (-not $expected) { Fail "no checksum recorded for $name" }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLower()
        if ($actual -ne $expected) { Fail "checksum mismatch for ${name}: expected $expected, got $actual" }
        return $actual
    }

    $sums = Save-File 'SHA256SUMS.windows'
    $wheel = Save-File "hypershell_runtime-$versionNumber-py3-none-win_amd64.whl"
    [void](Assert-Checksum $wheel $sums)

    if (-not $SdkOnly) {
        $zip = Save-File "hypershell-$versionNumber-windows-x86_64.zip"
        $archiveHash = Assert-Checksum $zip $sums
    }

    # --- standalone CLI --------------------------------------------------------

    if (-not $SdkOnly) {
        if (-not $InstallDir) {
            $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\hypershell'
        }
        Note "extracting the CLI to $InstallDir"
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Expand-Archive -Path $zip -DestinationPath $InstallDir -Force
        $cli = Join-Path $InstallDir 'hypershell.exe'
        if (-not (Test-Path $cli)) { Fail "hypershell.exe missing after extraction" }
        $cli = (Get-Item -LiteralPath $cli).FullName
        & $cli --version
        if ($LASTEXITCODE -ne 0) { Fail 'CLI version check failed' }
        if ($AddPath) {
            $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            if ($userPath -notlike "*$InstallDir*") {
                [Environment]::SetEnvironmentVariable('Path', "$userPath;$InstallDir", 'User')
                Note "added $InstallDir to the user PATH (new terminals only)"
            }
        } else {
            Note "CLI location: $cli (not on PATH; re-run with -AddPath to add it)"
        }
    }

    # --- Python SDK ------------------------------------------------------------

    if (-not $SkipSdk) {
        $python = Get-Command python -ErrorAction SilentlyContinue
        if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue }
        if (-not $python) { Fail "Python 3.11+ is required for the SDK; install it from python.org" }

        # Verify the interpreter that will actually run pip: an existing
        # venv wins over the PATH python, and its version and bitness may
        # differ from it.
        $venvPython = Join-Path $VenvDir 'Scripts\python.exe'
        $interpreter = if (Test-Path $venvPython) { $venvPython } else { $python.Source }
        $pythonVersion = & $interpreter -c "import sys; print('%d.%d.%d' % sys.version_info[:3])"
        if ([version]$pythonVersion -lt [version]'3.11.0') { Fail "the SDK needs Python 3.11 or newer (found $pythonVersion at $interpreter)" }
        $bits = & $interpreter -c "import struct; print(struct.calcsize('P') * 8)"
        if ("$bits" -ne '64') {
            Fail "a 64-bit Python is required for the win_amd64 SDK wheel (found $bits-bit at $interpreter)"
        }
        if (-not (Test-Path $venvPython)) {
            Note "creating virtualenv $VenvDir"
            & $python.Source -m venv $VenvDir
            if ($LASTEXITCODE -ne 0) { Fail "virtualenv creation failed" }
        }
        Note "installing the SDK wheel into $VenvDir"
        & $venvPython -m pip install --quiet --upgrade $wheel
        if ($LASTEXITCODE -ne 0) { Fail "pip install failed" }
        # Inner double quotes are stripped when PS 5.1 passes a single-quoted
        # argument to a native command; keep the -c code quote-free.
        & $venvPython -c 'import hypershell; print(hypershell.__version__)'
        if ($LASTEXITCODE -ne 0) { Fail "SDK import verification failed" }
    }

    if (!$SdkOnly -and !$SkipSandbox) {
        Install-WindowsSandbox $cli $archiveHash $zip
    }
    Write-Host ''
    Write-Host 'install.ps1: done.'
    if (-not $SkipSdk) { Write-Host "  Python SDK:  $VenvDir\Scripts\Activate.ps1" }
    Write-Host '  Documentation: https://gitcode.com/openeuler/hypershell (docs/)'
} finally {
    try { Remove-Item -LiteralPath $work.FullName -Recurse -Force -ErrorAction Stop }
    catch { Write-Warning "Temporary installer files retained: $work" }
}
