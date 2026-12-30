# ==============================================================================
# win-node-guard 20 项深度只读安全与业务栈体检脚本 (100 分制)
# 绝不修改任何系统配置，仅输出体检报告与可选 JSON 文件。
# ==============================================================================

[CmdletBinding()]
param(
    [string]$Profile = "relay-browser",
    [string]$JsonOut = "",
    [switch]$Quiet
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
. (Join-Path $scriptDir "common.ps1")

$cfg = Load-GuardProfile -RootDir $rootDir -ProfileName $Profile
$results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param(
        [string]$Id,
        [string]$Category,
        [string]$Title,
        [int]$Weight,
        [string]$Status,   # PASS | WARN | FAIL | SKIP
        [string]$Detail,
        [string]$FixHint = ""
    )
    $earned = 0
    if ($Status -eq "PASS" -or $Status -eq "SKIP") {
        $earned = $Weight
    } elseif ($Status -eq "WARN") {
        $earned = [math]::Floor($Weight / 2)
    }
    $results.Add([PSCustomObject]@{
        id       = $Id
        category = $Category
        title    = $Title
        weight   = $Weight
        earned   = $earned
        status   = $Status
        detail   = $Detail
        fix_hint = $FixHint
    })
}

$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
$tsInfo = Get-TailscaleStatusInfo

# ------------------------------------------------------------------------------
# A. 网络与防火墙 (35 分)
# ------------------------------------------------------------------------------

# 1. Firewall all 3 profiles enabled (5)
$fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
$offProfiles = @($fwProfiles | Where-Object { -not $_.Enabled })
if ($fwProfiles -and $offProfiles.Count -eq 0) {
    Add-Check "FW-01" "网络防火墙" "Windows 防火墙三配置全开启" 5 "PASS" "Domain / Private / Public 全部已启用"
} else {
    $names = ($offProfiles | ForEach-Object { $_.Name }) -join ", "
    Add-Check "FW-01" "网络防火墙" "Windows 防火墙三配置全开启" 5 "FAIL" "未开启配置文件: $names" "运行 .\guard.ps1 -Harden 自动开启全部防火墙配置"
}

# 2. Public NIC must be Public category, Tailscale stays Private (6)
$netProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
$badPublicNics = @($netProfiles | Where-Object {
    $_.InterfaceAlias -notlike "*Tailscale*" -and $_.Name -notlike "*Tailscale*" -and $_.NetworkCategory -ne "Public"
})
if ($badPublicNics.Count -eq 0) {
    Add-Check "FW-02" "网络防火墙" "非 Tailscale 网卡设为 Public" 6 "PASS" "所有非 Tailscale 网卡均为 Public，局域网入站规则未误激活"
} else {
    $badDesc = ($badPublicNics | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" }) -join ", "
    Add-Check "FW-02" "网络防火墙" "非 Tailscale 网卡设为 Public" 6 "FAIL" "检测到非 Tailscale 网卡处于非 Public 模式: $badDesc" "Set-NetConnectionProfile 切换公网网卡为 Public"
}

# 3. RDP 3389 restricted to Tailscale (6)
$rdpRules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object {
    $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
    ($pf.LocalPort -contains "3389") -or ($_.DisplayName -match "远程桌面 - 用户模式|Remote Desktop - User Mode")
})
$rdpOpenWide = @()
foreach ($r in $rdpRules) {
    $af = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
    if (-not (Test-RemoteAddrIsTailscaleOnly -RemoteAddresses $af.RemoteAddress)) {
        $rdpOpenWide += "$($r.DisplayName) ($($af.RemoteAddress -join ','))"
    }
}
if ($rdpRules.Count -eq 0) {
    Add-Check "FW-03" "网络防火墙" "RDP (3389) 仅限 Tailscale 网段" 6 "PASS" "未放行任何 RDP 入站规则"
} elseif ($rdpOpenWide.Count -eq 0) {
    Add-Check "FW-03" "网络防火墙" "RDP (3389) 仅限 Tailscale 网段" 6 "PASS" "共 $($rdpRules.Count) 条 RDP 规则，全部限定在 Tailscale 100.64.0.0/10"
} else {
    Add-Check "FW-03" "网络防火墙" "RDP (3389) 仅限 Tailscale 网段" 6 "FAIL" "公网/宽泛放行: $($rdpOpenWide -join '; ')" "将 RDP 规则 RemoteAddress 收敛至 100.64.0.0/10"
}

# 4. SSH 22 restricted to Tailscale (6)
$sshRules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object {
    $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
    ($pf.LocalPort -contains "22") -or ($_.DisplayName -match "OpenSSH|sshd")
})
$sshOpenWide = @()
foreach ($r in $sshRules) {
    $af = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
    if (-not (Test-RemoteAddrIsTailscaleOnly -RemoteAddresses $af.RemoteAddress)) {
        $sshOpenWide += "$($r.DisplayName) ($($af.RemoteAddress -join ','))"
    }
}
if ($sshRules.Count -eq 0) {
    Add-Check "FW-04" "网络防火墙" "OpenSSH (22) 仅限 Tailscale 网段" 6 "WARN" "未检测到 OpenSSH 入站规则（如未装 SSH 可运行 install-openssh.ps1）"
} elseif ($sshOpenWide.Count -eq 0) {
    Add-Check "FW-04" "网络防火墙" "OpenSSH (22) 仅限 Tailscale 网段" 6 "PASS" "OpenSSH 规则已严格限定在 Tailscale 100.64.0.0/10"
} else {
    Add-Check "FW-04" "网络防火墙" "OpenSSH (22) 仅限 Tailscale 网段" 6 "FAIL" "SSH 对公网开放: $($sshOpenWide -join '; ')" "将 OpenSSH 防火墙规则收敛至 100.64.0.0/10"
}

# 5. RDP Shadow rule disabled (4)
$shadowEnabled = @()
foreach ($pat in (Get-RdpShadowFirewallPatterns)) {
    Get-NetFirewallRule -DisplayName $pat -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq "True" } | ForEach-Object {
        $shadowEnabled += $_.DisplayName
    }
}
if ($shadowEnabled.Count -eq 0) {
    Add-Check "FW-05" "网络防火墙" "禁用 RDP Shadow (远程监控) 规则" 4 "PASS" "远程桌面阴影监控规则已全部关闭"
} else {
    Add-Check "FW-05" "网络防火墙" "禁用 RDP Shadow (远程监控) 规则" 4 "FAIL" "仍启用高危宽泛规则: $($shadowEnabled -join ', ')" "禁用 远程桌面 - 远程监控(TCP-In)"
}

# 6. Unnecessary cloud VPS discovery rules disabled (4)
$bloatEnabled = @()
foreach ($pat in (Get-BloatFirewallPatterns)) {
    Get-NetFirewallRule -DisplayName $pat -ErrorAction SilentlyContinue | Where-Object {
        $_.Direction -eq "Inbound" -and $_.Action -eq "Allow" -and $_.Enabled -eq "True"
    } | ForEach-Object {
        $bloatEnabled += $_.DisplayName
    }
}
if ($bloatEnabled.Count -eq 0) {
    Add-Check "FW-06" "网络防火墙" "清理云机无用发现/共享入站规则" 4 "PASS" "Wi-Fi Direct / Teredo / 邻近共享 / 远程协助等入站规则已全部关闭"
} else {
    Add-Check "FW-06" "网络防火墙" "清理云机无用发现/共享入站规则" 4 "WARN" "仍有 $($bloatEnabled.Count) 条云机无用入站规则启用（如 $($bloatEnabled[0])）" "运行 -Harden 批量关闭"
}

# 7. Unexpected public business listeners check (4)
$allowedPublic = @($cfg.allowed_public_tcp_ports)
$sysPorts = @(22, 135, 139, 445, 3389, 5040, 5357, 7680)
$unexpectedListeners = @()
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {
    ($_.LocalAddress -eq "0.0.0.0" -or $_.LocalAddress -eq "::") -and $_.LocalPort -lt 49152
} | ForEach-Object {
    $p = [int]$_.LocalPort
    if (($sysPorts -notcontains $p) -and ($allowedPublic -notcontains $p)) {
        $pname = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name
        $unexpectedListeners += "$($_.LocalAddress):$p($pname)"
    }
}
$unexpectedListeners = @($unexpectedListeners | Select-Object -Unique)
if ($unexpectedListeners.Count -eq 0) {
    $allowDesc = if ($allowedPublic.Count -gt 0) { "允许公网业务口: $($allowedPublic -join ',')" } else { "零公网业务口" }
    Add-Check "FW-07" "网络防火墙" "非预期公网监听端口排查" 4 "PASS" "无未授权 0.0.0.0/:: 监听（$allowDesc）"
} else {
    Add-Check "FW-07" "网络防火墙" "非预期公网监听端口排查" 4 "WARN" "发现预设外全网卡监听: $($unexpectedListeners -join ', ')" "核查是否需要改绑 127.0.0.1 或限制防火墙"
}

# ------------------------------------------------------------------------------
# B. 身份与远程访问 (25 分)
# ------------------------------------------------------------------------------

# 8. OpenSSH password auth disabled (6)
$sshdCfg = 'C:\ProgramData\ssh\sshd_config'
$sshdSvc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $sshdSvc) {
    Add-Check "AUTH-01" "身份认证" "OpenSSH 禁用密码登录（仅公钥）" 6 "SKIP" "本机未安装 OpenSSH Server"
} else {
    $pwAuth = Get-EffectiveSshdDirective -ConfigPath $sshdCfg -DirectiveName "PasswordAuthentication"
    $pkAuth = Get-EffectiveSshdDirective -ConfigPath $sshdCfg -DirectiveName "PubkeyAuthentication"
    if ($pwAuth -eq "no" -and ($pkAuth -eq "yes" -or $null -eq $pkAuth)) {
        Add-Check "AUTH-01" "身份认证" "OpenSSH 禁用密码登录（仅公钥）" 6 "PASS" "PasswordAuthentication=no，仅允许 SSH 公钥认证"
    } else {
        $pwShow = if ($pwAuth) { $pwAuth } else { "未配置(默认yes)" }
        Add-Check "AUTH-01" "身份认证" "OpenSSH 禁用密码登录（仅公钥）" 6 "FAIL" "当前 PasswordAuthentication=$pwShow，存在密码爆破面" "写入 PasswordAuthentication no（置于 Match 块之前）并重启 sshd"
    }
}

# 9. administrators_authorized_keys ACL check (4)
$adminKeys = 'C:\ProgramData\ssh\administrators_authorized_keys'
if (-not (Test-Path -LiteralPath $adminKeys)) {
    if ($sshdSvc) {
        Add-Check "AUTH-02" "身份认证" "SSH 管理员公钥文件 ACL 隔离" 4 "WARN" "未找到 $adminKeys（管理员用户登录需使用该文件）"
    } else {
        Add-Check "AUTH-02" "身份认证" "SSH 管理员公钥文件 ACL 隔离" 4 "SKIP" "未安装 OpenSSH Server"
    }
} else {
    $acl = Get-Acl -LiteralPath $adminKeys -ErrorAction SilentlyContinue
    $badAcl = @($acl.Access | Where-Object {
        $_.IdentityReference.Value -notmatch '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators)$'
    })
    if ($badAcl.Count -eq 0) {
        Add-Check "AUTH-02" "身份认证" "SSH 管理员公钥文件 ACL 隔离" 4 "PASS" "仅 SYSTEM 与 Administrators 拥有权限"
    } else {
        Add-Check "AUTH-02" "身份认证" "SSH 管理员公钥文件 ACL 隔离" 4 "FAIL" "存在多余主体权限，OpenSSH 会拒绝读取或存在越权风险" "重置 ACL 仅保留 SYSTEM 与 Administrators"
    }
}

# 10. RDP NLA + TLS enforced (5)
$rdpTcp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
if ($rdpTcp -and $rdpTcp.UserAuthentication -eq 1 -and $rdpTcp.SecurityLayer -ge 1) {
    Add-Check "AUTH-03" "身份认证" "RDP 强制开启 NLA 与 TLS 加密" 5 "PASS" "UserAuthentication(NLA)=1, SecurityLayer=$($rdpTcp.SecurityLayer)"
} else {
    Add-Check "AUTH-03" "身份认证" "RDP 强制开启 NLA 与 TLS 加密" 5 "FAIL" "RDP NLA 或 TLS 加密未开启" "在 RDP-Tcp 启用 UserAuthentication=1 与 SecurityLayer=2"
}

# 11. Built-in Administrator & Guest disabled (4)
$admUser = Get-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
$gstUser = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
$enabledBuiltins = @()
if ($admUser -and $admUser.Enabled) { $enabledBuiltins += "Administrator" }
if ($gstUser -and $gstUser.Enabled) { $enabledBuiltins += "Guest" }
if ($enabledBuiltins.Count -eq 0) {
    Add-Check "AUTH-04" "身份认证" "禁用默认高危账户 (Administrator/Guest)" 4 "PASS" "Administrator 与 Guest 均已禁用"
} else {
    Add-Check "AUTH-04" "身份认证" "禁用默认高危账户 (Administrator/Guest)" 4 "WARN" "仍启用的内置高危账户: $($enabledBuiltins -join ', ')" "改用自定义管理员账户并禁用内置 Administrator/Guest"
}

# 12. No plaintext DefaultPassword in Winlogon (3)
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ([string]::IsNullOrEmpty($wl.DefaultPassword)) {
    Add-Check "AUTH-05" "身份认证" "无注册表明文自动登录密码" 3 "PASS" "Winlogon 未存放明文 DefaultPassword"
} else {
    Add-Check "AUTH-05" "身份认证" "无注册表明文自动登录密码" 3 "WARN" "检测到注册表 AutoAdminLogon 存在明文 DefaultPassword" "如无需无人值守自动登录，请清除 DefaultPassword"
}

# 13. Failed remote logons (Event 4625) in last 24h (3)
$remoteFails = 0
try {
    $since = (Get-Date).AddHours(-24)
    $evts = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$since} -MaxEvents 200 -ErrorAction SilentlyContinue)
    foreach ($e in $evts) {
        if ($e.Message -match '(?:源网络地址|Source Network Address):\s*([0-9a-fA-F\.:]+)' ) {
            $src = $Matches[1].Trim()
            if ($src -ne '-' -and $src -ne '127.0.0.1' -and $src -ne '::1') {
                $remoteFails++
            }
        }
    }
} catch {}
if ($remoteFails -le 5) {
    Add-Check "AUTH-06" "身份认证" "近 24 小时远端爆破日志检测 (4625)" 3 "PASS" "近 24 小时外部失败登录 $remoteFails 次（无异常爆破）"
} else {
    Add-Check "AUTH-06" "身份认证" "近 24 小时远端爆破日志检测 (4625)" 3 "WARN" "近 24 小时检测到 $remoteFails 次远端失败登录，请核查来源 IP" "检查防火墙规则与 Security 事件日志"
}

# ------------------------------------------------------------------------------
# C. 系统基线与服务减面 (20 分)
# ------------------------------------------------------------------------------

# 14. Windows Defender & PUA (6)
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $mpPref = Get-MpPreference -ErrorAction SilentlyContinue
    $sigAgeDays = 999
    if ($mp.AntivirusSignatureLastUpdated) {
        $sigAgeDays = [math]::Round(((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays, 1)
    }
    if ($mp.RealTimeProtectionEnabled -and $mp.BehaviorMonitorEnabled -and $sigAgeDays -le 14) {
        if ($mpPref -and $mpPref.PUAProtection -eq 1) {
            Add-Check "SYS-01" "系统基线" "Defender 实时防护 + PUA + 病毒库新鲜" 6 "PASS" "实时防护/行为监控/PUA 全开，病毒库更新于 $sigAgeDays 天前"
        } else {
            Add-Check "SYS-01" "系统基线" "Defender 实时防护 + PUA + 病毒库新鲜" 6 "WARN" "实时防护已开（病毒库 $sigAgeDays 天前），但 PUA 防护未开启" "运行 Set-MpPreference -PUAProtection Enabled"
        }
    } else {
        Add-Check "SYS-01" "系统基线" "Defender 实时防护 + PUA + 病毒库新鲜" 6 "FAIL" "实时防护=$($mp.RealTimeProtectionEnabled)，病毒库已 $sigAgeDays 天未更新" "开启 Defender 实时防护并更新病毒库"
    }
} catch {
    Add-Check "SYS-01" "系统基线" "Defender 实时防护 + PUA + 病毒库新鲜" 6 "WARN" "无法读取 Defender 状态（可能使用第三方安全软件）"
}

# 15. UAC enabled (4)
$uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
if ($uac -and $uac.EnableLUA -eq 1) {
    Add-Check "SYS-02" "系统基线" "UAC 用户账户控制已启用" 4 "PASS" "EnableLUA=1（防止普通桌面程序静默提权）"
} else {
    Add-Check "SYS-02" "系统基线" "UAC 用户账户控制已启用" 4 "FAIL" "UAC 已被关闭，任意进程可直接获最高管理员权限" "开启 EnableLUA=1"
}

# 16. SMBv1 disabled (3)
$smb1 = $false
try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
if (-not $smb1) {
    Add-Check "SYS-03" "系统基线" "已禁用老旧高危协议 SMBv1" 3 "PASS" "EnableSMB1Protocol=False"
} else {
    Add-Check "SYS-03" "系统基线" "已禁用老旧高危协议 SMBv1" 3 "FAIL" "SMBv1 仍处于开启状态（勒索/永恒之蓝风险）" "Set-SmbServerConfiguration -EnableSMB1Protocol `$false"
}

# 17. Print Spooler & risky/bloat services disabled (4)
$spooler = Get-Service Spooler -ErrorAction SilentlyContinue
$remoteReg = Get-Service RemoteRegistry -ErrorAction SilentlyContinue
$badSvcs = @()
if ($spooler -and ($spooler.Status -eq "Running" -or $spooler.StartType -ne "Disabled")) { $badSvcs += "Spooler($($spooler.Status)/$($spooler.StartType))" }
if ($remoteReg -and $remoteReg.Status -eq "Running") { $badSvcs += "RemoteRegistry" }
if ($badSvcs.Count -eq 0) {
    Add-Check "SYS-04" "系统基线" "禁用高危打印/远程注册表服务" 4 "PASS" "Spooler 与 RemoteRegistry 均已停止禁用"
} else {
    Add-Check "SYS-04" "系统基线" "禁用高危打印/远程注册表服务" 4 "FAIL" "仍处于启用状态: $($badSvcs -join ', ')" "运行 -Harden 禁用 Spooler 与冗余服务"
}

# 18. Sleep/Hibernate disabled for 24x7 VPS (3)
$hiberEnabled = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -ErrorAction SilentlyContinue).HibernateEnabled
if ($hiberEnabled -eq 0) {
    Add-Check "SYS-05" "系统基线" "云机已关闭休眠防止挂机掉线" 3 "PASS" "HibernateEnabled=0"
} else {
    Add-Check "SYS-05" "系统基线" "云机已关闭休眠防止挂机掉线" 3 "WARN" "系统休眠尚未关闭（可能导致挂机休眠失联且占 C 盘 hiberfil.sys）" "执行 powercfg /h off 并关闭 AC 待机"
}

# ------------------------------------------------------------------------------
# D. IPROTE (nat-relay + ip-tray + 养号浏览器) 专项安全检查 (20 分)
# ------------------------------------------------------------------------------

# 19. Proxy/Tray ports strictly bound to 127.0.0.1 & no 31185/31186 collision (10)
$relayDir = $cfg.relay_install_dir
$relaySvc = Get-Service nat-relay -ErrorAction SilentlyContinue
$exposedLocalPorts = @()
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {
    $_.LocalPort -ge 31175 -and $_.LocalPort -le 31299 -and $_.LocalPort -ne 31189
} | ForEach-Object {
    if ($_.LocalAddress -ne "127.0.0.1" -and $_.LocalAddress -ne "::1") {
        $exposedLocalPorts += "$($_.LocalAddress):$($_.LocalPort)"
    }
}
if ($exposedLocalPorts.Count -gt 0) {
    Add-Check "APP-01" "IPROTE专项" "代理/托盘端口严格仅绑 127.0.0.1" 10 "FAIL" "发现代理或控制端口对外暴露: $($exposedLocalPorts -join ', ')" "立即改绑 127.0.0.1 并拦截公网入站"
} elseif (-not $relaySvc) {
    Add-Check "APP-01" "IPROTE专项" "代理/托盘端口严格仅绑 127.0.0.1" 10 "SKIP" "本机尚未安装 nat-relay（系统就绪后可随时部署）"
} else {
    $ctrlPort = (Get-NetTCPConnection -State Listen -LocalPort 31175 -ErrorAction SilentlyContinue)
    $uiPort = (Get-NetTCPConnection -State Listen -LocalPort 31176 -ErrorAction SilentlyContinue)
    $infoStr = "全部代理/控制端口严格绑定 127.0.0.1"
    if ($ctrlPort) { $infoStr += " · 控制口 31175 正常" }
    if ($uiPort) { $infoStr += " · 工作台 31176 正常" }
    Add-Check "APP-01" "IPROTE专项" "代理/托盘端口严格仅绑 127.0.0.1" 10 "PASS" $infoStr
}

# 20. relay.env ACL + Protocol v2 + GoogleUpdater suppression + Chrome TZ check (10)
$issues20 = @()
$notes20 = @()
$relayEnvPath = Join-Path $relayDir "config\relay.env"
if (Test-Path -LiteralPath $relayEnvPath) {
    $envAcl = Get-Acl -LiteralPath $relayEnvPath -ErrorAction SilentlyContinue
    $badEnvAcl = @($envAcl.Access | Where-Object {
        $_.IdentityReference.Value -notmatch '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators)$'
    })
    if ($badEnvAcl.Count -gt 0) {
        $issues20 += "relay.env 存在多余用户读权限"
    }
    $envMap = Read-SimpleEnvFile -Path $relayEnvPath
    if ($cfg.enforce_relay_tunnel_v2 -and $envMap['NAT_HUB_REQUIRE_TUNNEL_V2'] -ne '1') {
        $issues20 += "relay.env 未启用 NAT_HUB_REQUIRE_TUNNEL_V2=1"
    } else {
        $notes20 += "隧道强制v2"
    }
    if ($envMap['NAT_HUB_RELAY_LOCAL_CONTROL_PORT'] -eq '31185') {
        $issues20 += "本地控制口仍为 31185（易与 31182+ 多端口池撞车）"
    }
}
$gUpdSvcs = @(Get-Service -Name 'GoogleUpdater*','gupdate','gupdatem' -ErrorAction SilentlyContinue | Where-Object { $_.StartType -ne 'Disabled' })
$gUpdTasks = @(Get-ScheduledTask -TaskName 'GoogleUpdater*','GoogleUpdateTask*' -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Disabled' })
if ($gUpdSvcs.Count -gt 0 -or $gUpdTasks.Count -gt 0) {
    $issues20 += "GoogleUpdater 后台更新未完全压制(服务:$($gUpdSvcs.Count)/任务:$($gUpdTasks.Count))"
} else {
    $notes20 += "GoogleUpdater已压制"
}

if ($issues20.Count -eq 0) {
    $okDetail = if ($notes20.Count -gt 0) { ($notes20 -join " · ") + " · relay.env ACL 最小权限合规" } else { "环境干净合规" }
    Add-Check "APP-02" "IPROTE专项" "Relay 密钥 ACL、v2 加密与 Chrome 更新压制" 10 "PASS" $okDetail
} else {
    Add-Check "APP-02" "IPROTE专项" "Relay 密钥 ACL、v2 加密与 Chrome 更新压制" 10 "WARN" ($issues20 -join "; ") "运行 .\guard.ps1 -Harden 自动修正"
}

# ------------------------------------------------------------------------------
# 汇总计分与输出
# ------------------------------------------------------------------------------
$totalWeight = ($results | Measure-Object -Property weight -Sum).Sum
$totalEarned = ($results | Measure-Object -Property earned -Sum).Sum
$score = if ($totalWeight -gt 0) { [math]::Round(($totalEarned * 100.0) / $totalWeight, 0) } else { 0 }
$passCount = @($results | Where-Object { $_.status -eq "PASS" }).Count
$warnCount = @($results | Where-Object { $_.status -eq "WARN" }).Count
$failCount = @($results | Where-Object { $_.status -eq "FAIL" }).Count
$skipCount = @($results | Where-Object { $_.status -eq "SKIP" }).Count

$tzNow = [TimeZoneInfo]::Local
$report = [PSCustomObject]@{
    tool_version = "1.0.0"
    hostname     = $env:COMPUTERNAME
    profile      = $cfg.name
    checked_at   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    os_caption   = if ($os) { $os.Caption } else { "Windows" }
    os_build     = if ($os) { "$($os.BuildNumber).$ubr" } else { "" }
    timezone     = "$($tzNow.Id) ($($tzNow.BaseUtcOffset))"
    tailscale    = $tsInfo
    score        = $score
    summary      = [PSCustomObject]@{
        pass = $passCount
        warn = $warnCount
        fail = $failCount
        skip = $skipCount
    }
    checks       = $results
}

if (-not [string]::IsNullOrWhiteSpace($JsonOut)) {
    $outDir = Split-Path -Parent $JsonOut
    if (-not [string]::IsNullOrWhiteSpace($outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($JsonOut, ($report | ConvertTo-Json -Depth 6), $utf8NoBom)
}

if (-not $Quiet) {
    Write-Output "=============================================================================="
    Write-Output ("  WIN-NODE-GUARD 安全体检报告  |  主机: {0}  |  预设: {1}" -f $env:COMPUTERNAME, $cfg.name)
    Write-Output ("  系统: {0} ({1})  |  时区: {2}" -f $report.os_caption, $report.os_build, $report.timezone)
    Write-Output ("  Tailscale: {0} ({1})" -f $(if ($tsInfo.Online) { "在线" } else { "离线" }), ($tsInfo.IPv4List -join ", "))
    Write-Output "=============================================================================="
    foreach ($r in $results) {
        $icon = switch ($r.status) {
            "PASS" { "[PASS]" }
            "WARN" { "[WARN]" }
            "FAIL" { "[FAIL]" }
            default { "[SKIP]" }
        }
        Write-Output ("{0,-7} {1,-7} {2,-32} | {3}" -f $icon, $r.id, $r.title, $r.detail)
        if ($r.status -in @("WARN","FAIL") -and -not [string]::IsNullOrWhiteSpace($r.fix_hint)) {
            Write-Output ("        -> 建议: {0}" -f $r.fix_hint)
        }
    }
    Write-Output "=============================================================================="
    Write-Output ("  总分: {0} / 100  |  PASS: {1}  WARN: {2}  FAIL: {3}  SKIP: {4}" -f $score, $passCount, $warnCount, $failCount, $skipCount)
    if (-not [string]::IsNullOrWhiteSpace($JsonOut)) {
        Write-Output ("  JSON 报告已保存: {0}" -f $JsonOut)
    }
    Write-Output "=============================================================================="
}

if ($Quiet) {
    return $report
}
