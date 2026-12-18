# Hypershell installer for Windows (x64). Linux/macOS: packaging/install.sh.
#
# Download and run:
#   irm https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.ps1 | iex
#
# Or from a downloaded copy:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Version v0.2.0]
#       [-VenvDir .\.venv] [-SkipSdk] [-SdkOnly] [-InstallDir DIR] [-AddPath]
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
    [switch]$AddPath
)

$ErrorActionPreference = 'Stop'
$repo = 'openeuler/hypershell'
# HYPERSHELL_DOWNLOAD_BASE overrides the package download root (CI serves
# freshly built artifacts in the release layout from a local HTTP server).
$downloadBase = if ($env:HYPERSHELL_DOWNLOAD_BASE) { $env:HYPERSHELL_DOWNLOAD_BASE } else { "https://gitcode.com/$repo/releases/download" }
$apiUrl = "https://api.gitcode.com/api/v5/repos/$repo/releases"

function Fail([string]$Message) { throw "install.ps1: $Message" }
function Note([string]$Message) { Write-Host "install.ps1: $Message" }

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

# Gate on the OS architecture, not the process bitness: a 32-bit PowerShell
# console on x64 Windows can still install the x64 artifacts, but ARM64
# Windows cannot (the packages are x64-only). OSArchitecture is the real OS
# identity regardless of process bitness or emulation.
$osArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($osArchitecture -ne [System.Runtime.InteropServices.Architecture]::X64) {
    Fail "this installer targets x64 Windows (OS architecture: $osArchitecture)"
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
    }

    $sums = Save-File 'SHA256SUMS.windows'
    $wheel = Save-File "hypershell_runtime-$versionNumber-py3-none-win_amd64.whl"
    Assert-Checksum $wheel $sums

    if (-not $SdkOnly) {
        $zip = Save-File "hypershell-$versionNumber-windows-x86_64.zip"
        Assert-Checksum $zip $sums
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
        & $cli --version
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
        $version = & $interpreter -c "import sys; print('%d.%d.%d' % sys.version_info[:3])"
        if ([version]$version -lt [version]'3.11.0') { Fail "the SDK needs Python 3.11 or newer (found $version at $interpreter)" }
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

    Write-Host ''
    Write-Host 'install.ps1: done.'
    if (-not $SkipSdk) { Write-Host "  Python SDK:  $VenvDir\Scripts\Activate.ps1" }
    Write-Host '  Documentation: https://gitcode.com/openeuler/hypershell (docs/)'
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
