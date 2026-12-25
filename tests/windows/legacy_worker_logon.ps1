# Run as LocalSystem on a disposable VM with the selected policy already in
# effect. This test never configures group policy or removes a prior install.
# Inherited: Users can log on locally. NoApproval and Grant: no inherited
# allow or deny. Deny: Users are denied local logon, even after a grant.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Runtime,
    [Parameter(Mandatory)][string]$Sha256,
    [Parameter(Mandatory)][string]$CallerSid,
    [Parameter(Mandatory)][ValidateSet('Inherited','NoApproval','Grant','Deny')][string]$Case
)
$ErrorActionPreference = 'Stop'
$setup = Join-Path $PSScriptRoot '..\..\tools\windows\legacy-setup.ps1'
$parent = Join-Path $env:ProgramData 'HyperShell'
function Assert-Clean {
    if ((Test-Path $parent) -or (Get-Service HyperShellLegacy -ErrorAction SilentlyContinue)) {
        throw 'Expected no Legacy service or install directory.'
    }
}
Assert-Clean
$before = @(Get-LocalUser | ForEach-Object { $_.SID.Value })
$options = @{
    Runtime = $Runtime
    Sha256 = $Sha256
    CallerSid = $CallerSid
    GrantWorkerInteractiveLogon = $Case -ne 'NoApproval'
}
$installed = $false
try {
    try {
        & $setup @options
        $installed = $true
    } catch {
        if ($Case -notin 'Deny','NoApproval' -or $_.Exception.Message -notmatch '1385') { throw }
        if ($Case -eq 'Deny' -and $_.Exception.Message -notmatch 'still denied') { throw }
    }
    if ($installed -ne ($Case -in 'Inherited','Grant')) { throw "Unexpected setup result for $Case" }
    if ($installed) {
        if ((Get-Service HyperShellLegacy).Status -ne 'Running') { throw 'Service did not start.' }
        $receipt = Join-Path $parent 'Legacy\worker-logon-grant'
        if ((Test-Path $receipt) -ne ($Case -eq 'Grant')) { throw 'Unexpected grant receipt.' }
    }
} finally {
    if ($installed) { & $setup -Remove }
}
Assert-Clean
if (Get-LocalUser | Where-Object { $_.SID.Value -notin $before }) { throw 'New account left behind.' }
Write-Output "PASS Legacy worker logon $Case"
