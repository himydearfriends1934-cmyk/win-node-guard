# win-node-guard

专为 **Tailscale + OpenSSH + RDP + `nat-ip-rotation-hub`（`nat-relay` / `ip-tray` 多号养号工作台）** 打造的 Windows 节点安全体检与一键开箱加固工具包。

- **零外部依赖**：纯原生 PowerShell 5.1+（UTF-8 BOM + CRLF），兼容 Windows 10（含 LTSC 2021）、Windows 11、Windows Server 2016+。
- **防失联安全护栏**：
  - 未检测到 Tailscale 在线（`100.64.x.x`）时，自动拒绝切断公网 RDP / SSH。
  - 未检测到有效 SSH 公钥或 `sshd -t` 配置检验失败时，自动回滚并拒绝关闭 SSH 密码登录。
  - `relay-browser` 预设保留 `31189` 反向隧道口与公网双栈 IPv6，绝不破坏 Relay 隧道与 Chrome 登录态。
  - 绝不暴力破坏 Windows Defender PPL 受保护进程。

---

## 一、免 Git 一行开箱（推荐 · 新 Windows VPS 直接粘贴）

以**管理员身份**打开 PowerShell：

**方式 A：先只读体检打分（不改动系统，最安全）**
```powershell
irm https://raw.githubusercontent.com/himydearfriends1934-cmyk/win-node-guard/main/bootstrap.ps1 | iex
```

**方式 B：新机装好 Tailscale 上线后，一行完成下载 + 体检 + 加固 + 对齐美西时区 + 复测**
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/himydearfriends1934-cmyk/win-node-guard/main/bootstrap.ps1))) -All -Profile relay-browser -TargetTimezone US-West -DisableEdgeAutoLaunch
```

**方式 C：Git 拉库分步执行（含可选 OpenSSH 安装）**
```powershell
git clone https://github.com/himydearfriends1934-cmyk/win-node-guard.git C:\win-node-guard
cd C:\win-node-guard

# (可选) 若新机尚未装 OpenSSH，一键安装并写入管理员公钥 + 收敛至 Tailscale
powershell -ExecutionPolicy Bypass -File .\scripts\install-openssh.ps1 -PublicKey "ssh-ed25519 AAAA..."

# 体检 -> 加固 -> 对齐目标时区 -> 复测打分
powershell -ExecutionPolicy Bypass -File .\guard.ps1 -All -Profile relay-browser -TargetTimezone US-West -DisableEdgeAutoLaunch
```

执行完毕后，再去 Master 后台复制 Win Relay 一行安装命令（加 `-WithTray`），在 `http://127.0.0.1:31176` 一键装正版 Chrome Stable 即可投入生产。

---

## 二、常用命令

| 场景 | 命令 |
|---|---|
| **只读安全体检（20 项 100 分制）** | `.\guard.ps1 -Audit` |
| **只读体检并导出 JSON 报告** | `.\guard.ps1 -Audit -SaveReport` |
| **预演加固动作（不改系统）** | `.\guard.ps1 -Harden -WhatIf` |
| **一键加固（IPROTE Relay + 养号机）** | `.\guard.ps1 -Harden -Profile relay-browser` |
| **一键加固（通用节点，零公网口）** | `.\guard.ps1 -Harden -Profile generic-node` |
| **体检 → 加固 → 复测一条龙** | `.\guard.ps1 -All -Profile relay-browser` |
| **仅调整系统时区与养号环境** | `.\scripts\prepare-browser-host.ps1 -TargetTimezone US-East -SetCultureEnUS` |

支持 `-TargetTimezone` 快捷别名：`US-West`、`US-LA`、`US-Central`、`US-Chicago`、`US-East`、`US-NY`、`UK`、`DE`、`FR`、`JP`、`SG`、`HK`、`CN`（也支持任意标准 Windows 时区 ID）。

---

## 三、20 项安全与业务栈体检清单（100 分）

| 分类 | 权重 | 检查项 |
|---|---:|---|
| **A. 网络与防火墙** | 35 分 | `FW-01` 防火墙三配置全开；`FW-02` 非 Tailscale 网卡为 `Public`；`FW-03` RDP 3389 收敛 Tailscale；`FW-04` SSH 22 收敛 Tailscale；`FW-05` 禁用 RDP Shadow；`FW-06` 禁用 Wi-Fi Direct / Teredo / 邻近共享 / 远程协助等冗余规则；`FW-07` 非预期公网监听端口排查 |
| **B. 身份与远程访问** | 25 分 | `AUTH-01` OpenSSH 仅公钥禁密码；`AUTH-02` `administrators_authorized_keys` 最小 ACL；`AUTH-03` RDP 强制 NLA + TLS；`AUTH-04` 禁用内置 Administrator / Guest；`AUTH-05` 无注册表明文自动登录密码；`AUTH-06` 近 24h 远端失败登录（Event 4625）爆破检测 |
| **C. 系统基线与服务减面** | 20 分 | `SYS-01` Defender 实时/行为/PUA 防护与病毒库新鲜度；`SYS-02` UAC 开启；`SYS-03` 禁用 SMBv1；`SYS-04` 禁用 Print Spooler & RemoteRegistry；`SYS-05` 关闭休眠防止挂机掉线 |
| **D. IPROTE 专项安全** | 20 分 | `APP-01` `31175 / 31176 / 31179~31299` 严格仅绑 `127.0.0.1`；`APP-02` `relay.env` 最小 ACL + `NAT_HUB_REQUIRE_TUNNEL_V2=1` + 控制口避让 `31185` + `GoogleUpdater` 后台更新压制 |

---

## 四、目录结构

```text
win-node-guard/
├── bootstrap.ps1                     # 免 Git 一行开箱引导脚本 (irm ... | iex)
├── guard.ps1                         # 统一入口 (-Audit / -Harden / -All / -WhatIf)
├── profiles/
│   ├── relay-browser.json            # 默认：IPROTE Win Relay + 多号养号桌面
│   └── generic-node.json             # 通用私有 Windows 节点（零公网口 + 禁 SMB）
├── scripts/
│   ├── common.ps1                    # 公共工具与防锁死检测函数
│   ├── audit.ps1                     # 20 项只读体检打分与 JSON 导出
│   ├── harden.ps1                    # 幂等加固引擎（带防失联护栏）
│   ├── install-openssh.ps1           # 新机一键装 OpenSSH + 公钥 ACL + Tailscale 防火墙
│   └── prepare-browser-host.ps1      # 养号专机时区/休眠/GoogleUpdater/Edge 自启清理
└── tests/
    └── self_check.py                 # 跨平台编码、JSON Schema、语法与护栏静态校验
```
