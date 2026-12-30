# ==============================================================================
# win-node-guard 养号专机环境初始化脚本 (4C 8G 200G 新机开箱必备)
# 功能：对齐系统时区至主力 IP 地区、禁用休眠、压制 GoogleUpdater、可选禁 Edge 后台自启
# ==============================================================================

[CmdletBinding()]
param(
    [string]$TargetTimezone = "",  # 支持友好别名: US-West / US-Central / US-East / UK / DE / JP / SG，或标准 Windows 时区 ID
    [switch]$SetCultureEnUS,
    [switch]$DisableEdgeAutoLaunch
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir "common.ps1")
Assert-Administrator

$tzAliases = @{
    "US-West"    = "Pacific Standard Time"
    "US-LA"      = "Pacific Standard Time"
    "US-Central" = "Central Standard Time"
    "US-Chicago" = "Central Standard Time"
    "US-East"    = "Eastern Standard Time"
    "US-NY"      = "Eastern Standard Time"
    "UK"         = "GMT Standard Time"
    "DE"         = "W. Europe Standard Time"
    "FR"         = "Romance Standard Time"
    "JP"         = "Tokyo Standard Time"
    "SG"         = "Singapore Standard Time"
    "HK"         = "China Standard Time"
    "CN"         = "China Standard Time"
}

if (-not [string]::IsNullOrWhiteSpace($TargetTimezone)) {
    $resolvedTz = $TargetTimezone.Trim()
    foreach ($k in $tzAliases.Keys) {
        if ($k -ieq $resolvedTz) {
            $resolvedTz = $tzAliases[$k]
            break
        }
    }
    Write-Output "=== 1. 对齐 Windows 系统时区至: $resolvedTz ==="
    Set-TimeZone -Id $resolvedTz
    Write-Output ("[OK] 当前系统时区: " + [TimeZoneInfo]::Local.Id + " (" + [TimeZoneInfo]::Local.BaseUtcOffset + ")")
} else {
    Write-Output ("[INFO] 未指定 -TargetTimezone，保持当前时区: " + [TimeZoneInfo]::Local.Id)
}

if ($SetCultureEnUS) {
    Write-Output "=== 2. 对齐当前用户区域格式为 en-US ==="
    try {
        Set-Culture -CultureInfo "en-US"
        Set-WinSystemLocale -SystemLocale "en-US" -ErrorAction SilentlyContinue
        Write-Output "[OK] 已设置区域格式为 en-US（重启后完全生效）"
    } catch {
        Write-Output "[WARN] 设置区域格式失败（不影响 Chrome 独立 --lang 参数）: $_"
    }
}

Write-Output "=== 3. 关闭休眠与屏幕待机 ==="
& powercfg.exe /h off *> $null
& powercfg.exe /change monitor-timeout-ac 0 *> $null
& powercfg.exe /change standby-timeout-ac 0 *> $null
& powercfg.exe /change hibernate-timeout-ac 0 *> $null
Write-Output "[OK] 电源计划已配置为 7x24 不休眠"

Write-Output "=== 4. 压制 GoogleUpdater 后台自动更新 ==="
Get-Service -Name 'GoogleUpdater*','gupdate','gupdatem' -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue
    Set-Service -Name $_.Name -StartupType Disabled -ErrorAction SilentlyContinue
}
Get-ScheduledTask -TaskName 'GoogleUpdater*','GoogleUpdateTask*' -ErrorAction SilentlyContinue | ForEach-Object {
    Disable-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue | Out-Null
}
Write-Output "[OK] GoogleUpdater 服务与计划任务已禁用"

Write-Output "=== 4.5 系统内核防火墙阻断 Chrome 直连出站 UDP（防 WebRTC STUN / QUIC 泄露） ==="
$chromeRule = "win-node-guard-block-chrome-udp"
Get-NetFirewallRule -DisplayName $chromeRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $chromeRule -Direction Outbound -Action Block -Protocol UDP -Program "C:\Program Files\Google\Chrome\Application\chrome.exe" -Profile Any -Enabled True -Description "Block direct outbound UDP (WebRTC STUN / QUIC / raw DNS) from Chrome to prevent host IP leaks." | Out-Null
Write-Output "[OK] 已添加出站 UDP 阻断规则: $chromeRule"

if ($DisableEdgeAutoLaunch) {
    Write-Output "=== 5. 清理 Edge 后台开机驻留以释放内存给 Chrome 档案 ==="
    $runPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $props = Get-ItemProperty -Path $runPath -ErrorAction SilentlyContinue
    if ($props) {
        $props.PSObject.Properties | Where-Object { $_.Name -like "MicrosoftEdgeAutoLaunch*" } | ForEach-Object {
            Remove-ItemProperty -Path $runPath -Name $_.Name -ErrorAction SilentlyContinue
            Write-Output "[OK] 已移除自启项: $($_.Name)"
        }
    }
}

Write-Output "=============================================================================="
Write-Output "  养号专机环境已就绪！下一步可在 Master 后台复制 Win Relay 一行安装命令（带 -WithTray）"
Write-Output "  部署 nat-relay + ip-tray v1.1 工作台，并在 http://127.0.0.1:31176 一键装正版 Chrome Stable。"
Write-Output "=============================================================================="
