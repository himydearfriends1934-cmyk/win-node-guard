# ==============================================================================
# win-node-guard 幂等安全加固脚本 (PowerShell 5.1+ 兼容)
# 内置防锁死护栏：
#   1. Tailscale 未在线时拒绝切断公网 RDP/SSH（防失联）
#   2. 未检测到有效 SSH 公钥或 sshd -t 不通过时拒绝禁用密码登录
#   3. Relay 预设默认保留公网 31189 与双栈 IPv6，不破坏隧道业务
#   4. 绝不破坏 Defender PPL 受保护进程，绝不触碰 Chrome 登录态
# ==============================================================================

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Profile = "relay-browser",
    [switch]$Force
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
. (Join-Path $scriptDir "common.ps1")

if (-not $WhatIfPreference) {
    Assert-Administrator
}

$cfg = Load-GuardProfile -RootDir $rootDir -ProfileName $Profile
$tsInfo = Get-TailscaleStatusInfo
$tsCidr = if ($cfg.tailscale_cidr) { [string]$cfg.tailscale_cidr } else { "100.64.0.0/10" }

Write-Output "=============================================================================="
Write-Output ("  WIN-NODE-GUARD 安全加固  |  主机: {0}  |  预设: {1}" -f $env:COMPUTERNAME, $cfg.name)
if ($WhatIfPreference) {
    Write-Output "  [演练模式 -WhatIf] 仅预览将要执行的动作，不会修改系统"
}
Write-Output "=============================================================================="

function Invoke-Step {
    param(
        [string]$Target,
        [string]$Action,
        [scriptblock]$Body
    )
    if ($PSCmdlet.ShouldProcess($Target, $Action)) {
        & $Body
    }
}

# ------------------------------------------------------------------------------
# 1. 开启全部 Windows 防火墙配置
# ------------------------------------------------------------------------------
Invoke-Step "Windows Firewall (Domain/Private/Public)" "启用全部防火墙配置文件" {
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction SilentlyContinue
    Write-Output "[OK] 已确保 Domain / Private / Public 防火墙全开启"
}

# ------------------------------------------------------------------------------
# 2. 非 Tailscale 公网网卡设为 Public，Tailscale 网卡保持 Private
# ------------------------------------------------------------------------------
if ($cfg.set_non_tailscale_nics_public) {
    $profiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
    foreach ($np in $profiles) {
        $isTs = ($np.InterfaceAlias -like "*Tailscale*" -or $np.Name -like "*Tailscale*")
        if ($isTs) {
            if ($np.NetworkCategory -ne "Private") {
                Invoke-Step "NIC $($np.InterfaceAlias)" "设为 Private" {
                    Set-NetConnectionProfile -InterfaceIndex $np.InterfaceIndex -NetworkCategory Private -ErrorAction SilentlyContinue
                    Write-Output "[OK] Tailscale 网卡 $($np.InterfaceAlias) -> Private"
                }
            }
        } else {
            if ($np.NetworkCategory -ne "Public") {
                Invoke-Step "NIC $($np.InterfaceAlias)" "设为 Public" {
                    Set-NetConnectionProfile -InterfaceIndex $np.InterfaceIndex -NetworkCategory Public -ErrorAction SilentlyContinue
                    Write-Output "[OK] 公网网卡 $($np.InterfaceAlias) -> Public"
                }
            } else {
                Write-Output "[SKIP] 公网网卡 $($np.InterfaceAlias) 已是 Public"
            }
        }
    }
}

# ------------------------------------------------------------------------------
# 3. 收敛 RDP (3389) 与 OpenSSH (22) 仅放行 Tailscale 网段（带防锁死护栏！）
# ------------------------------------------------------------------------------
if ($cfg.restrict_rdp_to_tailscale -or $cfg.restrict_ssh_to_tailscale) {
    if (-not $tsInfo.Online -and -not $Force) {
        Write-Output "[GUARD] 未检测到 Tailscale 在线（无 100.64.x.x 地址），已自动跳过 RDP/SSH 防火墙收敛以防失联！请先登录 Tailscale 后重跑。"
    } else {
        if ($cfg.restrict_rdp_to_tailscale) {
            $rdpRules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object {
                $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
                ($pf.LocalPort -contains "3389") -or ($_.DisplayName -match "远程桌面 - 用户模式|Remote Desktop - User Mode")
            })
            foreach ($r in $rdpRules) {
                $af = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
                if (-not (Test-RemoteAddrIsTailscaleOnly -RemoteAddresses $af.RemoteAddress)) {
                    Invoke-Step "FW Rule $($r.DisplayName)" "收敛 RemoteAddress 为 $tsCidr" {
                        Set-NetFirewallRule -Name $r.Name -RemoteAddress $tsCidr
                        Write-Output "[OK] 已收敛 RDP 规则 [$($r.DisplayName)] -> $tsCidr"
                    }
                }
            }
            Invoke-Step "RDP NLA & TLS" "强制开启 NLA(1) 与 TLS(2)" {
                Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Type DWord -Value 1 -ErrorAction SilentlyContinue
                Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'SecurityLayer' -Type DWord -Value 2 -ErrorAction SilentlyContinue
                Write-Output "[OK] RDP 已强制 NLA=1 + SecurityLayer=2(TLS)"
            }
        }

        if ($cfg.restrict_ssh_to_tailscale) {
            $sshRules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object {
                $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
                ($pf.LocalPort -contains "22") -or ($_.DisplayName -match "OpenSSH|sshd")
            })
            foreach ($r in $sshRules) {
                $af = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
                if (-not (Test-RemoteAddrIsTailscaleOnly -RemoteAddresses $af.RemoteAddress)) {
                    Invoke-Step "FW Rule $($r.DisplayName)" "收敛 RemoteAddress 为 $tsCidr" {
                        Set-NetFirewallRule -Name $r.Name -RemoteAddress $tsCidr
                        Write-Output "[OK] 已收敛 SSH 规则 [$($r.DisplayName)] -> $tsCidr"
                    }
                }
            }
        }
    }
}

# ------------------------------------------------------------------------------
# 4. 禁用 RDP Shadow 与云机无用发现/共享防火墙规则
# ------------------------------------------------------------------------------
$fwPatterns = @()
if ($cfg.disable_rdp_shadow) { $fwPatterns += (Get-RdpShadowFirewallPatterns) }
if ($cfg.disable_bloat_fw_rules) { $fwPatterns += (Get-BloatFirewallPatterns) }
$fwDisabled = 0
foreach ($pat in $fwPatterns) {
    $rules = @(Get-NetFirewallRule -DisplayName $pat -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq "True" })
    foreach ($r in $rules) {
        if ($PSCmdlet.ShouldProcess("FW Rule $($r.DisplayName)", "禁用冗余入站/出站规则")) {
            Disable-NetFirewallRule -Name $r.Name
            $fwDisabled++
        }
    }
}
Write-Output "[OK] 本次禁用冗余/阴影防火墙规则: $fwDisabled 条"

# ------------------------------------------------------------------------------
# 5. OpenSSH 禁密码登录（带公钥存在校验 + sshd -t 校验自动回滚！）
# ------------------------------------------------------------------------------
$sshdSvc = Get-Service sshd -ErrorAction SilentlyContinue
$sshdCfg = 'C:\ProgramData\ssh\sshd_config'
if ($cfg.disable_ssh_password_auth -and $sshdSvc -and (Test-Path -LiteralPath $sshdCfg)) {
    $curPw = Get-EffectiveSshdDirective -ConfigPath $sshdCfg -DirectiveName "PasswordAuthentication"
    if ($curPw -eq "no") {
        Write-Output "[SKIP] OpenSSH 已禁用 PasswordAuthentication"
    } elseif (-not (Test-HasAuthorizedSshKey) -and -not $Force) {
        Write-Output "[GUARD] 未检测到任何有效 SSH 公钥（administrators_authorized_keys 或 ~/.ssh/authorized_keys），已跳过禁用密码登录以防锁死！"
    } else {
        Invoke-Step "OpenSSH ($sshdCfg)" "禁用 PasswordAuthentication，仅保留 PubkeyAuthentication" {
            $bak = "$sshdCfg.bak-" + (Get-Date -Format "yyyyMMdd-HHmmss")
            Copy-Item -LiteralPath $sshdCfg -Destination $bak -Force
            $lines = Get-Content -LiteralPath $sshdCfg
            $filtered = New-Object System.Collections.Generic.List[string]
            foreach ($ln in $lines) {
                if ($ln -match '^\s*#?\s*(PasswordAuthentication|PubkeyAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)\b') {
                    continue
                }
                $filtered.Add($ln)
            }
            $insertIdx = 0
            for ($i = 0; $i -lt $filtered.Count; $i++) {
                if ($filtered[$i] -match '^\s*Match\b') {
                    $insertIdx = $i
                    break
                }
                $insertIdx = $i + 1
            }
            $hardening = @(
                '# Hardened by win-node-guard',
                'PubkeyAuthentication yes',
                'PasswordAuthentication no',
                'KbdInteractiveAuthentication no'
            )
            $outLines = New-Object System.Collections.Generic.List[string]
            for ($i = 0; $i -lt $insertIdx; $i++) { $outLines.Add($filtered[$i]) }
            foreach ($h in $hardening) { $outLines.Add($h) }
            for ($i = $insertIdx; $i -lt $filtered.Count; $i++) { $outLines.Add($filtered[$i]) }

            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($sshdCfg, ($outLines -join "`r`n") + "`r`n", $utf8NoBom)

            $sshdExe = (Get-Command sshd.exe -ErrorAction SilentlyContinue).Source
            if (-not $sshdExe) { $sshdExe = 'C:\Windows\System32\OpenSSH\sshd.exe' }
            & $sshdExe -t -f $sshdCfg
            if ($LASTEXITCODE -ne 0) {
                Copy-Item -LiteralPath $bak -Destination $sshdCfg -Force
                throw "sshd -t 校验失败，已自动回滚 sshd_config"
            }
            Restart-Service sshd
            Write-Output "[OK] OpenSSH 已切换为仅公钥登录并通过 sshd -t 校验"
        }
    }
}

# ------------------------------------------------------------------------------
# 6. 系统基线加固：Defender PUA、SMBv1、Spooler、冗余服务、禁休眠
# ------------------------------------------------------------------------------
if ($cfg.enable_defender_pua) {
    Invoke-Step "Windows Defender" "开启 PUA 潜在有害应用防护" {
        Set-MpPreference -PUAProtection Enabled -ErrorAction SilentlyContinue
        Write-Output "[OK] Windows Defender PUA 防护已开启"
    }
}

if ($cfg.disable_smbv1) {
    Invoke-Step "SMB Server" "禁用 SMBv1 协议" {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
        Write-Output "[OK] SMBv1 已禁用"
    }
}

if ($cfg.disable_spooler) {
    $sp = Get-Service Spooler -ErrorAction SilentlyContinue
    if ($sp -and ($sp.Status -eq "Running" -or $sp.StartType -ne "Disabled")) {
        Invoke-Step "Service Spooler" "停止并禁用打印后台服务" {
            Stop-Service Spooler -Force -ErrorAction SilentlyContinue
            Set-Service Spooler -StartupType Disabled -ErrorAction SilentlyContinue
            Write-Output "[OK] Print Spooler 已停止并禁用"
        }
    }
}

if ($cfg.disable_lanman_server) {
    $ls = Get-Service LanmanServer -ErrorAction SilentlyContinue
    if ($ls -and ($ls.Status -eq "Running" -or $ls.StartType -ne "Disabled")) {
        Invoke-Step "Service LanmanServer" "停止并禁用 SMB 文件共享服务" {
            Stop-Service LanmanServer -Force -ErrorAction SilentlyContinue
            Set-Service LanmanServer -StartupType Disabled -ErrorAction SilentlyContinue
            Write-Output "[OK] LanmanServer (SMB) 已停止并禁用"
        }
    }
}

if ($cfg.disable_bloat_services) {
    $disabledSvcs = 0
    foreach ($svcName in (Get-BloatServiceNames)) {
        $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($s -and ($s.Status -eq "Running" -or $s.StartType -ne "Disabled")) {
            if ($PSCmdlet.ShouldProcess("Service $svcName", "停止并禁用冗余后台服务")) {
                Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
                Set-Service -Name $svcName -StartupType Disabled -ErrorAction SilentlyContinue
                $disabledSvcs++
            }
        }
    }
    Write-Output "[OK] 本次禁用冗余后台服务: $disabledSvcs 项"
}

if ($cfg.disable_sleep_and_hibernate) {
    Invoke-Step "Power Plan" "关闭休眠与待机防止 7x24 云机断连" {
        & powercfg.exe /h off *> $null
        & powercfg.exe /change monitor-timeout-ac 0 *> $null
        & powercfg.exe /change standby-timeout-ac 0 *> $null
        & powercfg.exe /change hibernate-timeout-ac 0 *> $null
        Write-Output "[OK] 已关闭休眠与 AC 自动待机"
    }
}

# ------------------------------------------------------------------------------
# 7. IPROTE 专项加固：压制 GoogleUpdater + relay.env ACL + 强制 v2 + 31175 控制口
# ------------------------------------------------------------------------------
if ($cfg.suppress_google_updater) {
    Invoke-Step "GoogleUpdater" "停用并禁用 GoogleUpdater 服务与计划任务" {
        Get-Service -Name 'GoogleUpdater*','gupdate','gupdatem' -ErrorAction SilentlyContinue | ForEach-Object {
            Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue
            Set-Service -Name $_.Name -StartupType Disabled -ErrorAction SilentlyContinue
        }
        Get-ScheduledTask -TaskName 'GoogleUpdater*','GoogleUpdateTask*' -ErrorAction SilentlyContinue | ForEach-Object {
            Disable-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue | Out-Null
        }
        Write-Output "[OK] GoogleUpdater 后台自动更新已压制"
    }
}

if ($cfg.block_chrome_outbound_udp) {
    $chromeCandidates = @(
        "C:\Program Files\Google\Chrome\Application\chrome.exe",
        "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
    ) | Where-Object { Test-Path -LiteralPath $_ }
    if ($chromeCandidates.Count -eq 0) {
        # Pre-install standard 64-bit path rule so Chrome is protected immediately after installation
        $chromeCandidates = @("C:\Program Files\Google\Chrome\Application\chrome.exe")
    }
    Invoke-Step "Chrome Outbound UDP Block (Anti-WebRTC/QUIC)" "在 Windows 内核防火墙阻断 chrome.exe 直连出站 UDP（防 WebRTC STUN / QUIC 泄真 IP）" {
        $ruleName = "win-node-guard-block-chrome-udp"
        Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        foreach ($cPath in $chromeCandidates) {
            New-NetFirewallRule -DisplayName $ruleName -Direction Outbound -Action Block -Protocol UDP -Program $cPath -Profile Any -Enabled True -Description "Block direct outbound UDP (WebRTC STUN / QUIC / raw DNS) from Chrome to prevent host IP leaks." | Out-Null
        }
        Write-Output "[OK] 已在系统防火墙阻断 chrome.exe 出站 UDP（桌面直开 Chrome 亦零 WebRTC STUN 泄露）"
    }
}

$relayEnvPath = Join-Path $cfg.relay_install_dir "config\relay.env"
if (Test-Path -LiteralPath $relayEnvPath) {
    Invoke-Step "Relay Config ACL ($relayEnvPath)" "收敛权限仅保留 SYSTEM 与 Administrators" {
        & icacls.exe $relayEnvPath /inheritance:r /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)" *> $null
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $envText = [System.IO.File]::ReadAllText($relayEnvPath)
    $changedEnv = $false

    if ($cfg.enforce_relay_tunnel_v2 -and $envText -notmatch '(?m)^NAT_HUB_REQUIRE_TUNNEL_V2=1\s*$') {
        if ($PSCmdlet.ShouldProcess("relay.env", "写入 NAT_HUB_REQUIRE_TUNNEL_V2=1")) {
            if ($envText -match '(?m)^NAT_HUB_REQUIRE_TUNNEL_V2=') {
                $envText = [Regex]::Replace($envText, '(?m)^NAT_HUB_REQUIRE_TUNNEL_V2=.*$', 'NAT_HUB_REQUIRE_TUNNEL_V2=1')
            } else {
                if (-not $envText.EndsWith("`n")) { $envText += "`r`n" }
                $envText += "NAT_HUB_REQUIRE_TUNNEL_V2=1`r`n"
            }
            $changedEnv = $true
        }
    }

    $targetCtrlPort = [int]$cfg.relay_local_control_port
    if ($targetCtrlPort -gt 0 -and $envText -notmatch ("(?m)^NAT_HUB_RELAY_LOCAL_CONTROL_PORT=" + $targetCtrlPort + "\s*$")) {
        if ($PSCmdlet.ShouldProcess("relay.env", "设置 NAT_HUB_RELAY_LOCAL_CONTROL_PORT=$targetCtrlPort")) {
            if ($envText -match '(?m)^NAT_HUB_RELAY_LOCAL_CONTROL_PORT=') {
                $envText = [Regex]::Replace($envText, '(?m)^NAT_HUB_RELAY_LOCAL_CONTROL_PORT=.*$', "NAT_HUB_RELAY_LOCAL_CONTROL_PORT=$targetCtrlPort")
            } else {
                if (-not $envText.EndsWith("`n")) { $envText += "`r`n" }
                $envText += "NAT_HUB_RELAY_LOCAL_CONTROL_PORT=$targetCtrlPort`r`n"
            }
            $changedEnv = $true
        }
    }

    if ($changedEnv -and -not $WhatIfPreference) {
        [System.IO.File]::WriteAllText($relayEnvPath, $envText, $utf8NoBom)
        if (Get-Service nat-relay -ErrorAction SilentlyContinue) {
            Restart-Service nat-relay
            Write-Output "[OK] 已更新 relay.env 并重启 nat-relay"
        }
    }
}

Write-Output "=============================================================================="
Write-Output "  安全加固执行结束。建议立即运行 .\guard.ps1 -Audit 核验最新评分。"
Write-Output "=============================================================================="
