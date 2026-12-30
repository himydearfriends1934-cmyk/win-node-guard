param(
    [string]$InstallDir = "C:\win-node-guard",
    [string]$Branch = "main",
    [switch]$Audit,
    [switch]$Harden,
    [switch]$All,
    [string]$Profile = "relay-browser",
    [string]$TargetTimezone = "",
    [switch]$SetCultureEnUS,
    [switch]$DisableEdgeAutoLaunch,
    [switch]$WhatIf,
    [switch]$Force,
    [switch]$DownloadOnly
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue
} catch {}

$repoSlug = "himydearfriends1934-cmyk/win-node-guard"
$zipUrl = "https://github.com/$repoSlug/archive/refs/heads/$Branch.zip"
$tmpRoot = Join-Path $env:TEMP ("win-node-guard-dl-" + [Guid]::NewGuid().ToString("N"))
$zipFile = Join-Path $tmpRoot "repo.zip"
$extractDir = Join-Path $tmpRoot "extract"

try {
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Write-Output ">>> Downloading $repoSlug ($Branch) ..."
    Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri $zipUrl -OutFile $zipFile

    Expand-Archive -LiteralPath $zipFile -DestinationPath $extractDir -Force
    $inner = Get-ChildItem -LiteralPath $extractDir -Directory | Select-Object -First 1
    if (-not $inner) {
        throw "Failed to locate extracted repository folder."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    foreach ($item in (Get-ChildItem -LiteralPath $inner.FullName)) {
        if ($item.Name -eq "reports") { continue }
        $dest = Join-Path $InstallDir $item.Name
        if (Test-Path -LiteralPath $dest) {
            Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue
        }
        Copy-Item -LiteralPath $item.FullName -Destination $dest -Recurse -Force
    }
    Write-Output "[OK] Installed/updated at $InstallDir"
} finally {
    if (Test-Path -LiteralPath $tmpRoot) {
        Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($DownloadOnly) {
    Write-Output "Done. Run: cd $InstallDir; .\guard.ps1 -Audit"
    return
}

$guardPath = Join-Path $InstallDir "guard.ps1"
if (-not $Audit -and -not $Harden -and -not $All) {
    & $guardPath -Audit -Profile $Profile -SaveReport
    Write-Output ""
    Write-Output "Next (run as Administrator for full hardening):"
    Write-Output "  cd $InstallDir"
    Write-Output "  powershell -ExecutionPolicy Bypass -File .\guard.ps1 -All -Profile $Profile"
} else {
    $invokeArgs = @{
        Profile = $Profile
    }
    if ($Audit) { $invokeArgs["Audit"] = $true }
    if ($Harden) { $invokeArgs["Harden"] = $true }
    if ($All) { $invokeArgs["All"] = $true }
    if (-not [string]::IsNullOrWhiteSpace($TargetTimezone)) { $invokeArgs["TargetTimezone"] = $TargetTimezone }
    if ($SetCultureEnUS) { $invokeArgs["SetCultureEnUS"] = $true }
    if ($DisableEdgeAutoLaunch) { $invokeArgs["DisableEdgeAutoLaunch"] = $true }
    if ($WhatIf) { $invokeArgs["WhatIf"] = $true }
    if ($Force) { $invokeArgs["Force"] = $true }
    & $guardPath @invokeArgs
}
