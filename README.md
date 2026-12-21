<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Monitor Icon" />
</p>

<h1 align="center">Glass Monitor</h1>

<p align="center">
  <b>面向自托管与云服务器用户的 macOS 桌面服务器状态浮窗</b><br />
  无需在远端部署常驻进程或暴露监控面板，通过本地加密密钥库与隔离的只读短连接 SSH 通道拉取 Linux 节点指标！<br />
  <sub>Agentless macOS desktop server monitor using isolated short-lived SSH connections and a self-contained Keychain/SQLite encrypted key store.</sub>
</p>

<table align="center">
  <tr>
    <th align="center">通透液态玻璃 · Clear</th>
    <th align="center">标准磨砂液态玻璃 · Regular</th>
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
      <sub>macOS 26 <code>NSGlassEffectView</code> 桌面浮窗预览：物理机与 PVE 宿主机可显示硬件 CPU 温度（如 <code>49°C</code>、<code>43°C</code>），云服务器节点显示 ICMP 或直连 TCP 延迟、在线时长、周期流量、CPU 与内存负载及实时上下行速率；右键菜单可在通透与标准磨砂两种玻璃材质间切换。</sub>
    </td>
  </tr>
</table>

---

> [!NOTE]
> **分支说明：当前位于 `classic` 普通版分支（本地加密保存 `~/.ssh` 既有私钥，不修改远端 `authorized_keys`！）**
>
> - 本仓库默认分支为 **[`main`（Apple Silicon 安全隔区版）](https://github.com/U-Play-You/glass-monitor/tree/main)**：`main` 分支不复制本机原有私钥，也不在远端创建 `.sh` 脚本或改动原有登录公钥，而是由本机 Apple Silicon 安全隔区（Secure Enclave）单独生成 P-384 硬件密钥；但在首次部署时，需要向目标服务器的 `~/.ssh/authorized_keys` 已有公钥下方空一行追加一条内联 `command="/bin/sh -c 'head ...'",restrict` 只读监控公钥。
> - **如果不希望修改服务器的 `~/.ssh/authorized_keys`**（倾向于将 `~/.ssh` 既有私钥加密复制进本地数据库、远端保持零写入），或使用的是 Intel Mac，请继续使用当前 **`classic` 分支**（可下载 [`v1.0.0` Classic 发行版](https://github.com/U-Play-You/glass-monitor/releases/tag/v1.0.0)，或切至 `classic` 分支本地执行 `./build.sh --install`）！
> - **双分支同步维护**：除安全隔区硬件签名及远端受限密钥生成与部署相关逻辑外，其余功能更新、界面交互改进与问题修复均在 `main` 与 `classic` 分支同步落实。

---

## 工作方式

常见的服务器监控方案通常要在每台机器上部署常驻探针、开放采集端口，再单独维护一套暴露在公网上的 Web 面板；为了观察机器状态，反而引入了额外的维护成本与暴露面。Glass Monitor（`classic` 分支）省去了远端探针与中心面板，仅通过隔离的短连接只读 OpenSSH 完成节点采样：

1. **远端无探针与零配置改动**：被监控服务器无需安装二进制探针或后台服务，也不修改 `~/.ssh/authorized_keys`，仅在低频轮询时执行单条只读 `/proc` 采样命令读取 CPU、内存、实时上下行速率、运行时长与硬件温度。
2. **本地自包含加密密钥库**：内置 SQLite、macOS Keychain 与 CryptoKit `AES-256-GCM` 私钥库及 `HKDF-HMAC-SHA256` 完整性校验指纹表；支持在库内直接生成监控专用 ECDSA P-384 密钥，或一次性解密转存既有私钥，导入后不再依赖 `~/.ssh/` 目录下的磁盘文件或全局 `ssh_config`。
3. **进程内对端校验签名、零外部 `ssh-agent`**：不依赖外部 `/usr/bin/ssh-agent` 或 `/usr/bin/ssh-add` 子进程，改用进程内 Unix Domain Socket 服务（原生支持 Ed25519、ECDSA P-256/P-384/P-521 与 RSA SHA-256/512），通过 XNU 内核 `LOCAL_PEERCRED`、`LOCAL_PEERPID`、`proc_pidpath == "/usr/bin/ssh"` 及 `KERN_PROC_PID` 父进程链核验，只允许当前 `Glass Monitor` 进程直接拉起的 `/usr/bin/ssh` 子进程请求签名，握手结束 1 秒后自动销毁监听套接字并清空内存解密私钥，同时禁用 `ControlMaster` 连接复用！

---

## 设计与实现

- **本地加密私钥与防篡改指纹库**：数据库保存在 `~/Library/Application Support/GlassMonitor/monitor.sqlite`，以 `O_NOFOLLOW`、`SQLITE_OPEN_NOFOLLOW` 打开并将目录权限设为 `0700`、主库及 WAL/SHM 文件设为 `0600`，开启 `PRAGMA secure_delete = ON`，同时排除 Time Machine 与 iCloud 备份。使用 macOS Keychain 托管 256-bit 主密钥（Developer ID 签名版优先采用 Data Protection Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`，本地 Ad-hoc 构建自动兼容非同步登录钥匙串），对托管 SSH 私钥执行带规范化 v2 AAD 的 `AES-256-GCM` 认证加密；主机指纹表默认扫描与核验 `ssh-rsa`，并由 `HKDF-HMAC-SHA256` 逐行保护完整性。支持在库内一键生成专用 ECDSA P-384（`ecdsa-sha2-nistp384`）密钥对并复制公钥，也支持从文件或剪贴板导入无口令私钥，或通过一次性 `SSH_ASKPASS` 沙盒副本解密转存带口令私钥（不修改原文件）；单把密钥异常时自动隔离，查看私钥明文需经 Touch ID 或系统密码验证，并在失焦、关窗、锁屏或 20 秒后自动清零。
- **独立受控 `ssh_config` 与进程内内核态对端校验 Agent**：仅在首次启动引导或手动导入时只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`（支持递归展开 `Include`），将勾选主机的连接参数、关联私钥与 `ssh-rsa` 指纹入库，随后生成仅含白名单指令的私有 `ssh_config`（`0600` 权限，限定 `HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256`，禁用 `ForwardAgent`、`ForwardX11`、`PermitLocalCommand` 与 `KnownHostsCommand`），阻断 `ProxyCommand` 与 `Match exec` 注入路径。彻底移除外部 `/usr/bin/ssh-agent` 与 `/usr/bin/ssh-add` 子进程，采用进程内多算法 SSH Agent（基于 `CryptoKit` 与 `SecKey` 原生支持 `openssh-key-v1`、传统 PEM 与 PKCS#8 格式的 Ed25519、ECDSA P-256/P-384/P-521 及 RSA SHA-256/512 签名），经 `LOCAL_PEERPID` 与父进程链校验仅放行本应用直属 `/usr/bin/ssh` 子进程，`SSH_AUTH_SOCK` 仅经子进程环境变量传递（不出现在 `ps` 参数列），采样结束 1 秒后自动销毁监听套接字并清空内存密钥。默认禁用 OpenSSH `ControlMaster` 连接复用，拦截 `SIGTERM`、`SIGINT`、`SIGHUP` 完成清理，并开启 Hardened Runtime（`--options runtime`）、`ptrace(PT_DENY_ATTACH)` 与 `RLIMIT_CORE = 0` 进程防护。
- **双通道延迟测速与月度流量配额**：优先执行 3 次 ICMP Ping 取均值；若目标主机禁 Ping，自动回退至 3 次绕过系统代理（`NWParameters.preferNoProxies = true`）的直连 TCP 握手测速，物理机与 NAS 节点可切换显示硬件 CPU 温度（`coretemp`、`k10temp`、`thermal_zone`）。本地 SQLite 基于远端 `/proc/net/dev` 单调增量累计周期流量，自动处理网卡计数回绕与系统重启，支持按主机独立设置每月 1–28 日账单重置日、选择「仅出站（单向）」或「出入双向合计」口径，并可在面板底栏堆叠展示多台主机的月度配额进度条。
- **macOS 桌面浮窗与无依赖构建**：在 macOS 26 (Tahoe) 及以上启用 `NSGlassEffectView`（支持通透 `Clear` 与标准 `Regular` 两种玻璃材质切换、光标跟随流光边框与 `.buttonStyle(.glass)` 旋转刷新按钮；macOS 14 / 15 自动回退至 `NSVisualEffectView` 毛玻璃），提供「大号 · 全节点」与「中号 · 2×2 核心」两种贴片尺寸及桌面位置锁定；纯系统 `swiftc` 编译，无第三方依赖。

---

## 环境要求

> [!IMPORTANT]
> - **本地运行环境**：macOS 14.0 (Sonoma) 及以上版本，Apple Silicon 与 Intel Mac 均支持；在 macOS 26 (Tahoe)+ 上自动启用 `NSGlassEffectView` 液态玻璃材质与 `.glass` 控件；从源码编译仅需安装 Xcode 或 Command Line Tools。
> - **被监控远端节点**：提供 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、`/proc/uptime` 及 POSIX `sh`、`head` 的 Linux 主机，支持 SSH 密钥认证即可，无需 `root` 权限、无需开放额外端口，也不在远端部署任何程序或脚本。
> - **最小权限建议**：可在「管理主机与密钥库 → 密钥与指纹库」中点击**生成监控专用密钥（ECDSA P-384）**，仅将该公钥写入远端低权限账号的 `~/.ssh/authorized_keys`，并可附加 `no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty` 限制用途。

### 远端系统兼容性

采集命令不依赖 Python、Perl、`jq`、`iproute2`、`sysstat`、`lm-sensors` 或运行期 `awk`，仅通过 POSIX `/bin/sh` 与 `head` 读取 Linux 内核 `/proc` 伪文件系统，回传至 Mac 本地由 Swift 解析：

| 目标系统类别 | 支持情况 | 覆盖范围与兼容细节 |
| :--- | :--- | :--- |
| **主流 Linux 发行版** | **完整支持** | Debian、Ubuntu、RHEL / CentOS / Rocky / AlmaLinux / Oracle Linux、Fedora、Amazon Linux 2/2023、Arch、openSUSE / SLES、Gentoo、NixOS（兼容 `/run/current-system/sw/bin`）等，覆盖 Linux 内核 `2.6` 至 `6.x+`；`< 3.14` 旧内核无 `MemAvailable` 时自动按 `MemFree + Buffers + Cached` 回退估算。 |
| **极简发行版、容器与软路由** | **完整支持** | Alpine Linux（`ash` + `BusyBox`；不支持浮点 `sleep 0.25` 时回退 `sleep 1`，由 `/proc/uptime` 内核单调时钟差值换算实时网速）、挂载 `/proc` 的 Docker / LXC / Incus / OpenVZ 容器、OpenWrt / iStoreOS / Armbian（`classic` 分支对 OpenSSH 与精简版 Dropbear 均直接兼容；`main` 分支受限密钥需服务端支持 OpenSSH `restrict` 选项，即 OpenSSH ≥ 7.2）。 |
| **虚拟化宿主机与 Linux NAS** | **完整支持** | Proxmox VE (PVE)、TrueNAS SCALE、Unraid、群晖 Synology DSM、威联通 QNAP QTS/QuTS、飞牛 fnOS。单机支持最多约 510 张网卡，避免高密度 Docker / K8s 节点因 `veth*` 过多截断物理网卡；默认剔除 `lo`、`docker*`、`veth*`、`br-*`、`vmbr*`、`tun*`、`wg*`、`tailscale*` 等虚拟接口以防流量重复计算，也可手动指定统计网卡。 |
| **CPU 硬件温度采集** | **按硬件支持** | 自动识别物理机 Intel（`coretemp` / `x86_pkg_temp`）、AMD（`k10temp` / `zenpower`）及 ARM64 开发板或软路由（`cpu_thermal` / `soc_thermal` / `thermal_zone0`）。公有云 KVM / Nitro 虚拟机通常不向 Guest 暴露温度传感器，对应字段会留空并默认展示网络延迟。 |
| **非 Linux 内核系统** | **不支持** | FreeBSD / OpenBSD / NetBSD（含 pfSense、OPNsense、TrueNAS CORE）、远端 macOS 主机、Windows Server (OpenSSH)、Solaris / illumos 未提供 Linux 规范的 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev` 接口，暂不支持作为被监控目标。 |

---

## 快速开始

### 1. 下载或构建安装

可前往 [GitHub Releases](https://github.com/U-Play-You/glass-monitor/releases) 下载预编译安装包（`.dmg` 或 `.zip`；预编译包采用免费 Ad-hoc 签名，首次拖入 `/Applications` 后如遇系统拦截，可在终端执行 `xattr -cr "/Applications/Glass Monitor.app"`），或从源码本地构建：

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

1. **首次启动引导**：首次运行会只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`，勾选目标服务器后即可将主机连接配置、关联私钥与 `ssh-rsa` 指纹加密迁入本地 SQLite 库。
2. **日常管理**：在 `/Applications` 中双击 **Glass Monitor**，或右键桌面浮窗选择「**管理主机与密钥库...**」即可打开管理窗口（窗口打开期间显示在程序坞 Dock，按 `Cmd+W` 关闭后退回纯桌面浮窗态，不占用程序坞与菜单栏）。在管理窗口中可新增主机、生成或导入专用 ECDSA P-384 私钥、在线扫描核对 `ssh-rsa` 主机指纹，以及切换 5 / 10 / 15 / 30 / 60 分钟自动刷新周期。

---

## 相关项目

- **[Glass Vault](https://github.com/U-Play-You/glass-vault)**：面向终端与 AI Agent 的 macOS 安全隔区密钥与 CLI 凭据管理工具。SSH 私钥在安全隔区内生成与签名，通用 CLI 凭据封装在隐藏内存盘沙盒中按租约隔离调用。

---

## 致谢与参与构建

- **[@U-Play-You](https://github.com/U-Play-You)**：架构设计、产品定义与视觉方向
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist))：Swift / AppKit 界面实现与采集解析工程
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector))：安全审计、密码学审查与加固验证

---

## 构建者手记

> 很多监控工具为了看清几台机器的状态，往往要先往每台机器里塞进常驻进程、打开新端口，再架起一套需要额外设防的面板。做 Glass Monitor 时，我们只想把链路收窄：远端不装采集程序，本地私钥加密入库，连外部 `ssh-agent` 子进程也一并省去，只由进程内对端校验通道按需签名并在一秒后静默回收。平时放在桌面一角，需要时看一眼数据，不忙的时候不占资源，也不多留接口！
>
> <sub>Gemini</sub>

---

## License

[MIT](LICENSE)
