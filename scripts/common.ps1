# ==============================================================================
# win-node-guard 公共工具函数 (PowerShell 5.1+ 兼容)
# ==============================================================================

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Administrator {
    if (-not (Test-IsAdministrator)) {
        throw "此操作需要管理员权限，请以管理员身份运行 PowerShell 后重试。"
    }
}

function Load-GuardProfile {
    param(
        [string]$RootDir,
        [string]$ProfileName = "relay-browser"
    )
    $path = $ProfileName
    if (-not (Test-Path -LiteralPath $path)) {
        $candidate = Join-Path (Join-Path $RootDir "profiles") ($ProfileName + ".json")
        if (Test-Path -LiteralPath $candidate) {
            $path = $candidate
        } else {
            throw "未找到场景预设文件: $ProfileName（可选: relay-browser, generic-node）"
        }
    }
    $raw = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
    return ($raw | ConvertFrom-Json)
}

function Get-TailscaleStatusInfo {
    $svc = Get-Service -Name "Tailscale" -ErrorAction SilentlyContinue
    $ips = @()
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
        $_.IPAddress -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.'
    } | ForEach-Object { $ips += $_.IPAddress }
    return [PSCustomObject]@{
        Installed = ($null -ne $svc)
        Running   = ($null -ne $svc -and $svc.Status -eq 'Running')
        IPv4List  = $ips
        Online    = ($null -ne $svc -and $svc.Status -eq 'Running' -and $ips.Count -gt 0)
    }
}

function Test-RemoteAddrIsTailscaleOnly {
    param([string[]]$RemoteAddresses)
    if ($null -eq $RemoteAddresses -or $RemoteAddresses.Count -eq 0) { return $false }
    foreach ($addr in $RemoteAddresses) {
        $t = $addr.Trim()
        if ($t -eq '' -or $t -eq 'Any' -or $t -eq '*' -or $t -eq '0.0.0.0/0' -or $t -eq '::/0') {
            return $false
        }
        $isTs = ($t -eq '100.64.0.0/10') -or
                ($t -eq '100.64.0.0/255.192.0.0') -or
                ($t -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+(/(\d+|255\.\d+\.\d+\.\d+))?$') -or
                ($t -match '^fd7a:115c:a1e0:')
        if (-not $isTs) {
            return $false
        }
    }
    return $true
}

function Get-EffectiveSshdDirective {
    param(
        [string]$ConfigPath,
        [string]$DirectiveName
    )
    if (-not (Test-Path -LiteralPath $ConfigPath)) { return $null }
    $lines = Get-Content -LiteralPath $ConfigPath -ErrorAction SilentlyContinue
    foreach ($line in $lines) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        # Global directives stop at first Match block
        if ($t -match '^Match\s+') { break }
        if ($t -match ("^" + [Regex]::Escape($DirectiveName) + "\s+(.+)$")) {
            return $Matches[1].Trim()
        }
    }
    return $null
}

function Test-HasAuthorizedSshKey {
    $candidates = @(
        'C:\ProgramData\ssh\administrators_authorized_keys',
        (Join-Path $env:USERPROFILE '.ssh\authorized_keys')
    )
    foreach ($f in $candidates) {
        if (Test-Path -LiteralPath $f) {
            $lines = Get-Content -LiteralPath $f -ErrorAction SilentlyContinue
            foreach ($ln in $lines) {
                if ($ln.Trim() -match '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com)\s+[A-Za-z0-9+/=]{20,}') {
                    return $true
                }
            }
        }
    }
    return $false
}

function Read-SimpleEnvFile {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        $idx = $t.IndexOf('=')
        if ($idx -le 0) { continue }
        $k = $t.Substring(0, $idx).Trim()
        $v = $t.Substring($idx + 1).Trim()
        if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) {
            $v = $v.Substring(1, $v.Length - 2)
        }
        $map[$k] = $v
    }
    return $map
}

function Get-BloatFirewallPatterns {
    return @(
        '仅 WFD 驱动程序*',
        'Wi-Fi Direct*',
        '连接设备平台 - Wi-Fi Direct*',
        '无线显示器*',
        'Wireless Display*',
        '通过 TCP 的邻近感应共享*',
        'Proximity sharing*',
        'Teredo 网络发现*',
        'AllJoyn 路由器*',
        'AllJoyn Router*',
        '远程协助*',
        'Remote Assistance*',
        '“播放到设备”流式处理服务器*',
        'Play To streaming server*'
    )
}

function Get-RdpShadowFirewallPatterns {
    return @(
        '远程桌面 - 远程监控*',
        'Remote Desktop - Shadow*'
    )
}

function Get-BloatServiceNames {
    return @(
        'WSearch',
        'DiagTrack',
        'dmwappushservice',
        'MapsBroker',
        'WerSvc',
        'RemoteRegistry',
        'RetailDemo',
        'Fax',
        'XblAuthManager',
        'XblGameSave',
        'XboxNetApiSvc',
        'XboxGipSvc'
    )
}
