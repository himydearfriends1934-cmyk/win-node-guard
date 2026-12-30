# ==============================================================================
# win-node-guard 统一入口脚本
# 用法示例：
#   .\guard.ps1 -Audit                                     # 只读 20 项体检打分
#   .\guard.ps1 -Harden -WhatIf                            # 预演加固动作不改系统
#   .\guard.ps1 -All                                       # 体检 -> 加固 -> 复测一条龙
#   .\guard.ps1 -All -TargetTimezone US-West               # 新机加固并对齐美西时区
#   .\guard.ps1 -All -Profile generic-node                 # 通用私有节点（零公网端口）
# ==============================================================================

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Audit,
    [switch]$Harden,
    [switch]$All,
    [string]$Profile = "relay-browser",
    [string]$TargetTimezone = "",
    [switch]$SetCultureEnUS,
    [switch]$DisableEdgeAutoLaunch,
    [switch]$Force,
    [switch]$SaveReport
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$rootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptsDir = Join-Path $rootDir "scripts"
$reportsDir = Join-Path $rootDir "reports"

if (-not $Audit -and -not $Harden -and -not $All) {
    $Audit = $true
}

$ts = Get-Date -Format "yyyyMMdd-HHmmss"

if ($Audit -and -not $All) {
    $jsonPath = if ($SaveReport) { Join-Path $reportsDir "audit-$env:COMPUTERNAME-$ts.json" } else { "" }
    & (Join-Path $scriptsDir "audit.ps1") -Profile $Profile -JsonOut $jsonPath
    exit 0
}

if ($Harden -and -not $All) {
    & (Join-Path $scriptsDir "harden.ps1") -Profile $Profile -Force:$Force -WhatIf:$WhatIfPreference
    if (-not [string]::IsNullOrWhiteSpace($TargetTimezone) -or $SetCultureEnUS -or $DisableEdgeAutoLaunch) {
        if (-not $WhatIfPreference) {
            & (Join-Path $scriptsDir "prepare-browser-host.ps1") -TargetTimezone $TargetTimezone -SetCultureEnUS:$SetCultureEnUS -DisableEdgeAutoLaunch:$DisableEdgeAutoLaunch
        } else {
            Write-Output "[WhatIf] 将执行 prepare-browser-host.ps1 (TargetTimezone=$TargetTimezone)"
        }
    }
    exit 0
}

if ($All) {
    Write-Output ">>> [阶段 1/3] 加固前安全体检..."
    $preJson = Join-Path $reportsDir "audit-pre-$env:COMPUTERNAME-$ts.json"
    & (Join-Path $scriptsDir "audit.ps1") -Profile $Profile -JsonOut $preJson

    Write-Output ""
    Write-Output ">>> [阶段 2/3] 执行安全加固与专机就绪..."
    & (Join-Path $scriptsDir "harden.ps1") -Profile $Profile -Force:$Force -WhatIf:$WhatIfPreference
    if (-not [string]::IsNullOrWhiteSpace($TargetTimezone) -or $SetCultureEnUS -or $DisableEdgeAutoLaunch) {
        if (-not $WhatIfPreference) {
            & (Join-Path $scriptsDir "prepare-browser-host.ps1") -TargetTimezone $TargetTimezone -SetCultureEnUS:$SetCultureEnUS -DisableEdgeAutoLaunch:$DisableEdgeAutoLaunch
        } else {
            Write-Output "[WhatIf] 将执行 prepare-browser-host.ps1 (TargetTimezone=$TargetTimezone)"
        }
    }

    Write-Output ""
    Write-Output ">>> [阶段 3/3] 加固后复测核验..."
    $postJson = Join-Path $reportsDir "audit-post-$env:COMPUTERNAME-$ts.json"
    & (Join-Path $scriptsDir "audit.ps1") -Profile $Profile -JsonOut $postJson
}
