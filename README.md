<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Monitor Icon" />
</p>

<h1 align="center">Glass Monitor</h1>

<p align="center">
  <b>面向自托管与云服务器玩家的 macOS 原生液态玻璃无探针桌面监控</b><br />
  无需在远端机器部署任何探针或暴露主控面板，直接通过隔离加密的只读短连接 SSH 通道采集 Linux 节点指标，常驻桌面却安静无感。<br />
  <sub>Native, agentless macOS Liquid Glass desktop server monitor powered by isolated short-lived SSH &amp; a self-contained Keychain/SQLite encrypted vault.</sub>
</p>

<table align="center">
  <tr>
    <th align="center">通透液态玻璃（Liquid Glass · Clear）</th>
    <th align="center">标准磨砂液态玻璃（Liquid Glass · Regular）</th>
  </tr>
  <tr>
    <td align="center">
      <img src="Resources/Preview-Clear.jpg" height="368" alt="Glass Monitor Clear Liquid Glass Preview" />
    </td>
    <td align="center">
      <img src="Resources/Preview-Regular.jpg" height="368" alt="Glass Monitor Regular Liquid Glass Preview" />
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <sub>macOS 26 原生 <code>NSGlassEffectView</code> 桌面浮窗实机预览：物理机 / PVE 宿主机支持展示硬件 CPU 温度（<code>49°C</code> / <code>43°C</code>），云服务器节点自适应展示 ICMP / 直连 TCP 延迟、在线时长、流量统计、CPU / 内存负载条与实时上下行速率，支持右键一键切换通透与标准两种液态玻璃质感。</sub>
    </td>
  </tr>
</table>

---

> [!NOTE]
> **分支说明：当前位于 `classic` 普通版分支（直接复制加密保存 `~/.ssh` 既有私钥，不向远端 `authorized_keys` 新增密钥）**
>
> - 本仓库默认标准分支为 **[`main`（Apple Silicon 安全隔区版 / Secure Enclave Edition）](https://github.com/U-Play-You/glass-monitor/tree/main)**：`main` 分支虽然具备芯片级与协议层安全保障（不会复制本机原有私钥、不在远端创建任何 `.sh` 脚本文件、绝不删除原有登录公钥，而是由本机 **Apple Silicon 安全隔区芯片自动生成独立的 P-384 硬件密钥**），**但需要向目标服务器的 `~/.ssh/authorized_keys` 添加内容**（在已有公钥下方空一行追加一条内联 `command="/bin/sh -c 'head ...'",restrict` 的只读监控公钥）。
> - **如果你无法接受向服务器的 `~/.ssh/authorized_keys` 添加上述受限监控公钥**（更倾向于直接将 `~/.ssh` 既有私钥复制加密保存在本地数据库、远端 `authorized_keys` 保持 100% 零改动），或使用 Intel Mac，请继续使用当前 **`classic` 分支**（可直接下载 [`v1.0.0` Classic 发行版](https://github.com/U-Play-You/glass-monitor/releases/tag/v1.0.0) 或切至 `classic` 分支本地执行 `./build.sh --install`）。
> - **双分支同步维护说明**：**除非涉及安全隔区（Secure Enclave）以及 `~/.ssh` → 安全隔区受限密钥迁移/生成的专属更新，其余所有功能更新、UI 交互改进与问题修复在 `main` 与 `classic` 双分支一律同步更新**，使用 `classic` 分支不会错过任何通用特性升级。

---

## 它是干什么的？

传统的服务器监控方案往往需要在每台机器上安装常驻 Agent、开放额外通信端口，并维护一座暴露在公网上的 Web 主控面板——为了观察基础设施，反而引入了新的运维负担与攻击面。**Glass Monitor** 将节点监控收敛回最朴素、最安全的原语——**受限只读 OpenSSH**：

1. **远端零探针、零面板暴露**：被监控服务器无需安装任何二进制探针或后台服务，仅在低频轮询时通过单条只读 `/proc` 采样指令读取 CPU、内存、实时上下行速率、运行时长与硬件温度。
2. **自包含加密密钥库、脱离 `~/.ssh` 明文文件**：内置 **SQLite + macOS Keychain + CryptoKit (AES-256-GCM)** 自包含私钥库与 **HKDF-HMAC-SHA256** 完整性校验指纹库；支持库内直接生成监控专用 **ECDSA P-384** 密钥或一次性解密转存既有私钥，导入后不再依赖 `~/.ssh/` 磁盘文件或全局 `ssh_config`。
3. **按需拉起、空闲零驻留**：私有 `ssh-agent -D` 仅在 SSH 握手瞬间按需拉起，采样结束 **1 秒后自动退场**，并强制禁用 `ControlMaster` 持久化复用连接（日常空闲后台 `0` `ssh-agent` 且 `0` `ssh [mux]` 驻留），配合锁屏/休眠即时锁库断连与孤儿进程启动自愈回收，把存在感降到最低。

---

## 核心特性

- **自包含加密私钥与防篡改指纹库（Keychain + AES-256-GCM + HMAC-SHA256）**：
  - 数据库存储于 `~/Library/Application Support/GlassMonitor/monitor.sqlite`（`O_NOFOLLOW` + `fchmod` `0700` 目录、`0600` 主库与 WAL/SHM 文件、`SQLITE_OPEN_NOFOLLOW`、`PRAGMA secure_delete = ON`，并自动排除 Time Machine / iCloud 备份）。
  - 使用 **macOS Keychain** 托管 256-bit 主密钥（Developer ID 签名版优先采用 Data Protection Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`，本地 Ad-hoc 构建自动兼容非同步登录钥匙串），对托管 SSH 私钥执行带规范化 v2 AAD 的 **AES-256-GCM** 认证加密；主机指纹表默认扫描与核验 **`ssh-rsa`**，并由 **HKDF-HMAC-SHA256** 逐行保护完整性。
  - 支持库内一键生成专用 **ECDSA P-384**（`ecdsa-sha2-nistp384`）密钥对并复制公钥，亦支持从文件/剪贴板导入无口令私钥或通过一次性 `SSH_ASKPASS` 沙盒副本解密转存带口令私钥（绝不修改原文件）；单把密钥异常自动隔离，查看私钥明文需通过 **Touch ID / 系统密码** 验证并在失焦、关窗、锁屏或 20 秒后自动清零。
- **独立受控 `ssh_config` 与零残留生命周期**：
  - 仅在首次启动引导（或手动导入）时只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`（支持递归 `Include` 展开），将勾选主机的连接参数、关联私钥与 `ssh-rsa` 指纹持久化入库，随后生成仅含白名单安全指令的私有 `ssh_config`（`0600`，强制 `HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256`，显式禁用 `ForwardAgent`、`ForwardX11`、`PermitLocalCommand`、`KnownHostsCommand`），彻底阻断 `ProxyCommand` / `Match exec` 注入链路。
  - 引用计数按需管理私有 `/usr/bin/ssh-agent -D`：仅在活跃 SSH 操作期间短暂注入已启用主机的私钥，操作完成后 **1 秒自动销毁进程与选择器**；完整拦截 `SIGTERM` / `SIGINT` / `SIGHUP` 优雅收尾，并通过 `O_CLOEXEC` `flock` 实例锁在启动时自动清理任何异常退出遗留的孤儿 `ssh-agent` 与 `gm-*` 临时目录。
- **短连接零驻留与双通道智能测速**：
  - 强制禁用 OpenSSH `ControlMaster` 持久化连接复用（移除全部复用状态与持久化套接字，后台 `0` `ssh [mux]` 驻留），默认启用 **Hardened Runtime（`--options runtime`）+ `ptrace(PT_DENY_ATTACH)` + `RLIMIT_CORE = 0`** 进程硬化。
  - 优先执行 3 次 ICMP Ping 取均值；若目标主机禁 Ping，自动回退至 3 次绕过系统代理（`NWParameters.preferNoProxies = true`）的直连 TCP 握手测速，物理机 / NAS 节点可切换展示硬件 CPU 温度（`coretemp` / `k10temp` / `thermal_zone`）。
- **自定义账单重置日与多主机配额进度条**：
  - 基于远端 `/proc/net/dev` 单调增量在本地 SQLite 持续估算周期流量（自动处理网卡计数回绕与系统重启），支持为每台主机独立配置 **每月 1–28 日** 账单重置日、「仅出站（单向）」或「出入双向合计」口径，并支持勾选多台主机在面板底栏堆叠展示月度配额进度条。
- **原生 macOS 液态玻璃交互与零依赖构建**：
  - 在 macOS 26 (Tahoe) 及以上启用原生 `NSGlassEffectView`（支持通透 `Clear` / 标准 `Regular` 液态玻璃实时切换、光标跟随柔和流光边框与 `.buttonStyle(.glass)` 旋转刷新按钮；macOS 14 / 15 自动回退至原生 `NSVisualEffectView` 毛玻璃），提供「大号 · 全节点」与「中号 · 2×2 核心」两种贴片尺寸及桌面位置锁定；纯系统 `swiftc` 原生编译，零第三方依赖。

---

## 系统环境要求 / System Requirements

> [!IMPORTANT]
> - **本地运行环境**：**macOS 14.0 (Sonoma) 及以上**（Apple Silicon 与 Intel Mac 均支持；在 **macOS 26 (Tahoe)+** 上自动启用原生 `NSGlassEffectView` 液态玻璃材质与 `.glass` 控件）；从源码构建仅需安装 Xcode 或 Command Line Tools。
> - **被监控远端节点**：标准 **Linux** 主机（具备 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、`/proc/uptime` 及 POSIX `sh` / `head`，支持 SSH 密钥认证即可，无需 `root` 权限、无需开放额外端口、无需部署任何远端程序或脚本）。
> - **最小权限建议**：推荐在「管理主机与密钥库 → 密钥与指纹库」中点击 **生成监控专用密钥（ECDSA P-384）**，仅将该公钥写入远端低权限账号的 `~/.ssh/authorized_keys`（可附加 `no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty` 进一步限制用途）。

### 被监控服务器系统适用范围（解析兼容性矩阵）

采集端不依赖 Python、Perl、`jq`、`iproute2`、`sysstat`、`lm-sensors` 或运行时 `awk`，仅通过 POSIX `/bin/sh` + `head` 读取 Linux 内核标准 `/proc` 伪文件系统并传回 Mac 本地由 Swift 原生解析，因此**适用于绝大多数（99%+）Linux 服务器、VPS、虚拟化宿主机、软路由与 NAS**：

| 目标系统类别 | 适用状态 | 覆盖范围与兼容细节 |
| :--- | :--- | :--- |
| **主流 Linux 服务器发行版** | **原生完整支持** | Debian、Ubuntu、RHEL / CentOS / Rocky / AlmaLinux / Oracle Linux、Fedora、Amazon Linux 2/2023、Arch、openSUSE / SLES、Gentoo、**NixOS**（已兼容 `/run/current-system/sw/bin`）等（Linux 内核 `2.6` – `6.x+` 全系；`< 3.14` 老内核无 `MemAvailable` 时自动按 `MemFree + Buffers + Cached` 回退估算）。 |
| **极简 Linux / 容器 / 软路由** | **原生完整支持** | **Alpine Linux**（`ash` + `BusyBox`；无浮点 `sleep 0.25` 时自动回退 `sleep 1`，并由 `/proc/uptime` 内核单调时钟差值精确换算实时网速）、Docker / LXC / Incus / OpenVZ 容器（挂载 `/proc` 即可）、**OpenWrt / iStoreOS / Armbian**（`classic` 分支对 OpenSSH 与精简 Dropbear 均直接兼容；`main` 安全隔区受限密钥需服务端支持 OpenSSH `restrict` 选项，即 **OpenSSH ≥ 7.2**）。 |
| **虚拟化宿主机与 Linux NAS** | **原生完整支持** | **Proxmox VE (PVE)**、**TrueNAS SCALE**、Unraid、群晖 **Synology DSM**、威联通 **QNAP QTS/QuTS**、飞牛 **fnOS**。单机支持最多约 **510 张网卡**（高密度 Docker / K8s 节点不会因 `veth*` 过多截断物理网卡），默认自动剔除 `lo`、`docker*`、`veth*`、`br-*`、`vmbr*`、`tun*`、`wg*`、`tailscale*` 等虚拟接口防止流量翻倍，亦可在设置中手动指定网卡。 |
| **CPU 硬件温度采集** | **按硬件条件自适应** | 自动识别物理机 Intel（`coretemp` / `x86_pkg_temp`）、AMD（`k10temp` / `zenpower`）及 ARM64 开发板/软路由（`cpu_thermal` / `soc_thermal` / `thermal_zone0`）；公有云 KVM/Nitro 虚拟机通常不向 Guest 暴露温度传感器，温度项会自动留空并默认展示网络延迟。 |
| **非 Linux 内核系统** | **不支持** | **FreeBSD / OpenBSD / NetBSD**（含 pfSense、OPNsense、TrueNAS CORE）、**远端 macOS 主机**、**Windows Server (OpenSSH)**、Solaris / illumos 均不提供 Linux 规范的 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev` 接口，暂不支持作为被监控目标节点。 |

---

## 快速开始

### 1. 下载或构建安装

可直接从 [GitHub Releases](https://github.com/U-Play-You/glass-monitor/releases) 下载最新自动编译打包的安装包（`.dmg` / `.zip`，支持 Apple Silicon + macOS 14.0+，在 macOS 26+ 上启用原生液态玻璃；因采用免费 Ad-hoc 签名，首次拖入 `/Applications` 后若遇系统拦截可执行 `xattr -cr "/Applications/Glass Monitor.app"`），或从源码本地构建：

```bash
chmod +x build.sh
./build.sh --install   # 编译并原子安装至 "/Applications/Glass Monitor.app"

# 可选：配置登录后自动启动
cp Resources/com.uplayyou.glassmonitor.plist ~/Library/LaunchAgents/
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.uplayyou.glassmonitor.plist

# 正式对外分发构建（强制 Developer ID + Hardened Runtime + Timestamp，不回退 Ad-hoc）
GLASS_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./build.sh --release
```

### 2. 导入主机与密钥

1. **首次启动引导**：首次运行会自动只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`，勾选需要监控的服务器后即可一键将主机配置、关联私钥与 `ssh-rsa` 指纹加密迁入本地 SQLite 库。
2. **日常管理**：在 `/Applications` 或启动台中双击 **Glass Monitor**（或右键桌面浮窗 →「**管理主机与密钥库...**」）即可打开主界面（打开期间常驻程序坞 Dock，按 `Cmd+W` 关闭后自动退回纯桌面浮窗后台态，不占用程序坞与顶部菜单栏），即可新增主机、生成或导入专用 **ECDSA P-384** 私钥、在线扫描核对 **`ssh-rsa`** 主机指纹，以及切换 5 / 10 / 15 / 30 / 60 分钟低频自动刷新周期。

---

## 贡献者与致谢 / Contributors & Credits

- **[@U-Play-You](https://github.com/U-Play-You)** — Architecture, Product Design & Visual Direction
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist)) — Co-Builder, Swift / AppKit / Liquid Glass & Telemetry Engineering
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector)) — Security Auditing, Cryptographic Review & Hardening Verification
- 与姊妹项目 **[Glass Vault](https://github.com/U-Play-You/glass-vault)**（面向终端与 AI Agent 的 macOS Secure Enclave 硬件密钥与零明文 CLI 凭据保险箱）共享同一套 macOS 原生液态玻璃设计语言与最小权限安全理念。

---

## AI 构建者寄语 / Builder Notes

> 监控工具最容易犯的错，是为了看清几台机器的状态，先往每台机器里塞进新的常驻进程、打开新的端口、再架起一座需要日夜防备的新面板。做 Glass Monitor 时，我们想试着克制一点：远端不装探针，本地不留明文，连临时拉起的 `ssh-agent` 用完一秒后也会安静退场。最好的状态面板就该像桌面一角的一块透明玻璃——你瞥一眼时它在，你忙起来时，它不添乱，也不留痕。
>
> —— Gemini

---

## License

[MIT](LICENSE)
