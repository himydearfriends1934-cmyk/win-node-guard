# ==============================================================================
# win-node-guard 一键免 Git 引导脚本 (Public Repo Bootstrap)
# 用法 1（默认只读体检，不改系统）：
#   irm https://raw.githubusercontent.com/himydearfriends1934-cmyk/win-node-guard/main/bootstrap.ps1 | iex
# 用法 2（直接传参：体检 + 加固 + 对齐美西时区 + 复测）：
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/himydearfriends1934-cmyk/win-node-guard/main/bootstrap.ps1))) -All -TargetTimezone US-West
# ==============================================================================

[CmdletBinding()]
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
} catch {}

$repoSlug = "himydearfriends1934-cmyk/win-node-guard"
$zipUrl = "https://github.com/$repoSlug/archive/refs/heads/$Branch.zip"
$tmpRoot = Join-Path $env:TEMP ("win-node-guard-dl-" + [Guid]::NewGuid().ToString("N"))
$zipFile = Join-Path $tmpRoot "repo.zip"
$extractDir = Join-Path $tmpRoot "extract"

try {
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Write-Output ">>> 正在下载 $repoSlug ($Branch) ..."
    Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri $zipUrl -OutFile $zipFile

    Expand-Archive -LiteralPath $zipFile -DestinationPath $extractDir -Force
    $inner = Get-ChildItem -LiteralPath $extractDir -Directory | Select-Object -First 1
    if (-not $inner) {
        throw "解压仓库 ZIP 后未找到目录"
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
    Write-Output "[OK] 已更新至 $InstallDir"
} finally {
    if (Test-Path -LiteralPath $tmpRoot) {
        Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($DownloadOnly) {
    Write-Output "下载完成，可进入 $InstallDir 运行 .\guard.ps1 -Audit 或 .\guard.ps1 -All"
    return
}

$guardPath = Join-Path $InstallDir "guard.ps1"
if (-not $Audit -and -not $Harden -and -not $All) {
    & $guardPath -Audit -Profile $Profile -SaveReport
    Write-Output ""
    Write-Output "提示：如需一键安全加固并复测，请以管理员身份运行："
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
