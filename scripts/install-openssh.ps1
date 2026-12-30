# ==============================================================================
# win-node-guard 新机一键部署 OpenSSH Server + 公钥 + 仅限 Tailscale 防火墙
# 适用场景：刚到手的新 Windows VPS（如 Win10 LTSC / Win11 / Server）
# ==============================================================================

[CmdletBinding()]
param(
    [string]$PublicKey = "",
    [string]$PublicKeyFile = "",
    [string]$TailscaleCIDR = "100.64.0.0/10",
    [switch]$KeepPasswordAuth
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir "common.ps1")
Assert-Administrator

Write-Output "=== 1. 检查并安装 Windows OpenSSH Server ==="
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc) {
    $cap = Get-WindowsCapability -Online | Where-Object { $_.Name -like "OpenSSH.Server*" } | Select-Object -First 1
    if ($cap -and $cap.State -ne "Installed") {
        Write-Output "正在安装 $($cap.Name) ..."
        Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    }
}
Set-Service -Name sshd -StartupType Automatic
Start-Service -Name sshd
Write-Output "[OK] sshd 服务已运行"

Write-Output "=== 2. 写入 SSH 公钥与最小权限 ACL ==="
$keys = @()
if (-not [string]::IsNullOrWhiteSpace($PublicKey)) {
    $keys += $PublicKey.Trim()
}
if (-not [string]::IsNullOrWhiteSpace($PublicKeyFile)) {
    if (-not (Test-Path -LiteralPath $PublicKeyFile)) {
        throw "公钥文件不存在: $PublicKeyFile"
    }
    Get-Content -LiteralPath $PublicKeyFile | ForEach-Object {
        if ($_.Trim() -ne "" -and -not $_.Trim().StartsWith("#")) {
            $keys += $_.Trim()
        }
    }
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$adminKeyFile = 'C:\ProgramData\ssh\administrators_authorized_keys'
if ($keys.Count -gt 0) {
    New-Item -ItemType Directory -Path 'C:\ProgramData\ssh' -Force | Out-Null
    $existing = @()
    if (Test-Path -LiteralPath $adminKeyFile) {
        $existing = @(Get-Content -LiteralPath $adminKeyFile -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -ne "" })
    }
    foreach ($k in $keys) {
        if ($existing -notcontains $k) { $existing += $k }
    }
    [System.IO.File]::WriteAllText($adminKeyFile, ($existing -join "`r`n") + "`r`n", $utf8NoBom)
    & icacls.exe $adminKeyFile /inheritance:r /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)" *> $null
    Write-Output "[OK] 已写入 $($keys.Count) 条公钥至 $adminKeyFile 并锁定 ACL"
} else {
    Write-Output "[WARN] 未传入 -PublicKey 或 -PublicKeyFile，请确认已有公钥后再禁密码登录"
}

Write-Output "=== 3. 配置 OpenSSH 防火墙规则（收敛至 $TailscaleCIDR） ==="
$existingFw = Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
if (-not $existingFw) {
    New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -DisplayName "OpenSSH SSH Server (sshd)" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -RemoteAddress $TailscaleCIDR | Out-Null
} else {
    Set-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -Enabled True -RemoteAddress $TailscaleCIDR
}
Write-Output "[OK] TCP 22 入站规则已收敛至 $TailscaleCIDR"

if (-not $KeepPasswordAuth -and (Test-HasAuthorizedSshKey)) {
    Write-Output "=== 4. 禁用 SSH 密码登录，仅保留公钥 ==="
    $sshdCfg = 'C:\ProgramData\ssh\sshd_config'
    $bak = "$sshdCfg.bak-init"
    if (-not (Test-Path -LiteralPath $bak)) { Copy-Item -LiteralPath $sshdCfg -Destination $bak -Force }
    $lines = Get-Content -LiteralPath $sshdCfg
    $filtered = New-Object System.Collections.Generic.List[string]
    foreach ($ln in $lines) {
        if ($ln -match '^\s*#?\s*(PasswordAuthentication|PubkeyAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)\b') { continue }
        $filtered.Add($ln)
    }
    $insertIdx = 0
    for ($i = 0; $i -lt $filtered.Count; $i++) {
        if ($filtered[$i] -match '^\s*Match\b') { $insertIdx = $i; break }
        $insertIdx = $i + 1
    }
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $insertIdx; $i++) { $out.Add($filtered[$i]) }
    $out.Add('# Configured by win-node-guard install-openssh.ps1')
    $out.Add('PubkeyAuthentication yes')
    $out.Add('PasswordAuthentication no')
    $out.Add('KbdInteractiveAuthentication no')
    for ($i = $insertIdx; $i -lt $filtered.Count; $i++) { $out.Add($filtered[$i]) }
    [System.IO.File]::WriteAllText($sshdCfg, ($out -join "`r`n") + "`r`n", $utf8NoBom)

    $sshdExe = 'C:\Windows\System32\OpenSSH\sshd.exe'
    & $sshdExe -t -f $sshdCfg
    if ($LASTEXITCODE -ne 0) {
        Copy-Item -LiteralPath $bak -Destination $sshdCfg -Force
        throw "sshd -t 校验失败，已回滚配置"
    }
    Restart-Service sshd
    Write-Output "[OK] 已禁用密码登录，OpenSSH 仅允许公钥认证"
}
