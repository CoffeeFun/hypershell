# Exercise the installer against the Windows packages and manifest built by CI.
param([string]$Dist = 'dist')

$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '../../packaging/install.ps1'
$archive = @(Get-ChildItem -LiteralPath $Dist -Filter 'hypershell-*-windows-x86_64.zip')
if ($archive.Count -ne 1 -or $archive[0].Name -notmatch '^hypershell-(.+)-windows-x86_64\.zip$') {
    throw 'Expected one Windows CLI archive'
}
$release = $Matches[1]
$zipName = $archive[0].Name
$installDir = Join-Path $env:TEMP ("hypershell-test-" + [guid]::NewGuid())

# Replace only the download step. Never modify the original release artifacts.
function Invoke-WebRequest($Uri, $OutFile) {
    $name = Split-Path -Leaf $OutFile
    Copy-Item -LiteralPath (Join-Path $Dist $name) -Destination $OutFile
    if ($name -eq 'SHA256SUMS.windows' -and $Scenario -eq 'missing') {
        (Get-Content -LiteralPath $OutFile).Replace($zipName, "other $zipName") |
            Set-Content -LiteralPath $OutFile
    }
    if ($name -like '*.whl' -and $Scenario -eq 'corrupt') {
        Add-Content -LiteralPath $OutFile -Value 'corrupt'
    }
}

function Test-Install($Scenario, $ExpectedError) {
    try {
        & $installer -Version $release -SkipSdk -SkipSandbox -InstallDir $installDir
    } catch {
        if (-not $ExpectedError -or $_.Exception.Message -notlike $ExpectedError) { throw }
        return
    }
    if ($ExpectedError) { throw "Installer accepted the $Scenario case" }
}

try {
    Test-Install 'missing' "install.ps1: no checksum recorded for $zipName"
    Test-Install 'corrupt' 'install.ps1: checksum mismatch for *.whl:*'
    Test-Install 'valid'
    if (-not (Test-Path (Join-Path $installDir 'hypershell.exe'))) { throw 'CLI not installed' }
} finally {
    Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue
}
