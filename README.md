<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Monitor Icon" />
</p>

<h1 align="center">Glass Monitor</h1>

<p align="center">
  <b>面向自托管与云服务器玩家的 macOS 原生液态玻璃安全隔区桌面监控</b><br />
  无需在远端机器部署常驻服务或暴露主控面板，基于 Apple Silicon 安全隔区（Secure Enclave）硬件私钥与受限只读 SSH 采集 Linux 节点指标，常驻桌面却安静无感。<br />
  <sub>Native, agentless macOS Liquid Glass desktop server monitor powered by Apple Silicon Secure Enclave P-384 hardware keys, an in-process peer-verified SSH agent &amp; restricted read-only OpenSSH.</sub>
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

> [!WARNING]
> **分支选择必读：`main`（默认安全隔区标准分支）虽然具备芯片级与协议层安全保障，但需要向远端 `~/.ssh/authorized_keys` 添加一条受限监控公钥！**
>
> - **`main`（当前默认标准分支 · Apple Silicon 安全隔区版）的安全保障与远端改动边界**：
>   1. **本地芯片级隔离**：从 `~/.ssh/config` 导入主机时，**绝不读取或复制保存你本机 `~/.ssh` 原有的私钥**，而是由本机 **Apple Silicon 安全隔区（Secure Enclave）芯片自动为每台服务器生成一对独立的 `ecdsa-sha2-nistp384` 硬件密钥**（私钥永久封存于芯片内物理不可导出，经进程内内核态对端校验 Agent 签名，0 外部 `ssh-agent` 子进程）。
>   2. **远端零 `.sh` 脚本落盘、不触碰原有公钥，但需向 `authorized_keys` 追加受限条目**：它**不会在你的服务器上创建任何 `.sh` 脚本文件或守护进程**，也**绝不删除或改动你原有的日常登录公钥**；但为了实现 OpenSSH 服务端协议层只读锁死，**需要通过本机既有 SSH 登录向目标服务器的 `~/.ssh/authorized_keys` 添加内容**——具体是在你已有的公钥下方**空出一行（在 `command=` 前插入一个换行）进行清晰分隔**，追加一条仅允许 `head` 读取 `/proc` 状态文件的内联受限公钥（原始 `/proc` 文本传回 Mac 本地由 Swift 原生解析）：
>      ```text
>      ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... your-existing-login-key
>
>      command="/bin/sh -c 'PATH=/usr/bin:/bin:/run/current-system/sw/bin:${PATH:-}; head -n 1 /proc/stat /proc/uptime 2>/dev/null; head -n 512 /proc/net/dev /dev/null 2>/dev/null; case ${SSH_ORIGINAL_COMMAND:-} in *fast*) ;; *) sleep 0.25 2>/dev/null || sleep 1; echo ===GM2===; head -n 1 /proc/stat /proc/uptime 2>/dev/null; head -n 512 /proc/net/dev /dev/null 2>/dev/null;; esac; echo ===GM3===; head -n 40 /proc/uptime /proc/meminfo /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp1_input /sys/class/thermal/thermal_zone0/temp 2>/dev/null; :'",restrict ecdsa-sha2-nistp384 AAAAE2VjZHNh... glassmonitor-se
>      ```
> - **如果你无法接受向服务器的 `~/.ssh/authorized_keys` 添加上述受限监控公钥**（希望直接将本机 `~/.ssh` 既有私钥复制加密保存在本地数据库、远端 `authorized_keys` 保持 100% 零改动），或者你使用的是无安全隔区的 Intel Mac，**请切换到 [`classic` 普通版分支](https://github.com/U-Play-You/glass-monitor/tree/classic)**（或直接下载 [`v1.0.0` Classic 发行版](https://github.com/U-Play-You/glass-monitor/releases/tag/v1.0.0)）。
> - **双分支同步维护说明**：**除非涉及安全隔区（Secure Enclave）以及 `~/.ssh` → 安全隔区受限密钥迁移/生成的专属更新，其余所有功能更新、UI 交互改进与问题修复在 `main` 与 `classic` 双分支一律同步更新**，切换至 `classic` 分支不会错过任何通用特性升级。

| 对比维度 | `main` 默认标准分支（安全隔区版） | [`classic` 普通版分支](https://github.com/U-Play-You/glass-monitor/tree/classic) |
| :--- | :--- | :--- |
| **从 `~/.ssh` 迁移方式** | 只读解析主机与指纹，**由安全隔区芯片自己生成全新 P-384 硬件密钥**（零本地软件私钥副本） | 只读解析主机与指纹，**直接将既有软件私钥复制并经 AES-256-GCM 加密保存**于本地 SQLite |
| **远端服务器改动** | **零 `.sh` 脚本文件落盘**，但**需在 `~/.ssh/authorized_keys` 已有公钥下方空一行追加一条内联 `command="/bin/sh -c 'head ...'",restrict` 只读公钥**（原有登录密钥原封不动） | **完全不修改远端 `~/.ssh/authorized_keys`**（远端 100% 零写入） |
| **主密钥与私钥存储** | Apple Silicon 安全隔区硬件密封（macOS 26+ `ML-KEM-1024 + P-256` / `master-key.se`）+ 芯片内 P-384 签名 | macOS Keychain 256-bit 主密钥 + SQLite AES-256-GCM 软件私钥库 |
| **本地 Agent 隔离** | **进程内 `LOCAL_PEERPID` + 父进程链内核强校验**（0 `ssh-agent` 子进程，仅放行本应用直属 `/usr/bin/ssh`）+ Hardened Runtime + `PT_DENY_ATTACH` | 按需拉起私有 `/usr/bin/ssh-agent -D`，握手结束 1 秒后自动回收 |
| **硬件要求** | **Apple Silicon Mac**（配备 Secure Enclave，macOS 14.0+，推荐 macOS 26+） | Apple Silicon 与 Intel Mac 通用（macOS 14.0+） |

---

## 它是干什么的？

传统的服务器监控方案往往需要在每台机器上安装常驻 Agent、开放额外通信端口，并维护一座暴露在公网上的 Web 主控面板——为了观察基础设施，反而引入了新的运维负担与攻击面。**Glass Monitor**（`main` 安全隔区标准分支）将节点监控收敛回最硬核、最克制的硬件与协议原语——**Apple Silicon 安全隔区 + OpenSSH `restrict` 受限只读通道**：

1. **私钥永不出安全隔区芯片**：每台被监控服务器的 `ecdsa-sha2-nistp384` 私钥在 Apple Silicon 安全隔区协处理器内生成并永久驻留（`unlockedDevice` 策略：解锁状态下静默后台轮询零弹窗，锁屏/休眠瞬间在芯片层物理断签），内存中永远不存在任何可导出的 SSH 私钥标量。
2. **远端零脚本落盘 + 内联 `command="...",restrict` 零执行面**：不在远端服务器落盘任何 `.sh` 脚本文件，仅在服务器 `~/.ssh/authorized_keys` 已有公钥下方空一行追加一条内联 `command="/bin/sh -c 'head ...'",restrict` 公钥——由 OpenSSH 服务端在协议层直接锁死禁止分配 PTY、禁止端口/X11/Agent 转发、禁止执行除 `head` 读取 `/proc` 与 `hwmon` 原始文本外的任何命令，所有指标聚合均在 Mac 本地由 Swift 原生解析。
3. **进程内内核态对端校验、零外部 `ssh-agent`**：彻底移除外部 `/usr/bin/ssh-agent` 与 `/usr/bin/ssh-add` 子进程，改用进程内 Unix Domain Socket 服务，通过 XNU 内核 `LOCAL_PEERCRED` + `LOCAL_PEERPID` + `proc_pidpath == "/usr/bin/ssh"` + `KERN_PROC_PID` 父进程链溯源，**仅允许当前 `Glass Monitor` 进程直接拉起的 `/usr/bin/ssh` 子进程请求签名**；同用户下的任何其他应用连接均被直接拒绝。

---

## 核心特性

- **全链路安全隔区硬件加密与进程硬化**：
  - 数据库存储于 `~/Library/Application Support/GlassMonitor/monitor.sqlite`（`O_NOFOLLOW` + `fchmod` `0700` 目录、`0600` 主库与 WAL/SHM 文件、`PRAGMA secure_delete = ON`，自动排除 Time Machine / iCloud 备份）。
  - 256-bit 数据库主密钥由 **Apple Silicon 安全隔区**直接密封于 `master-key.se`（在 **macOS 26+** 上启用 `SecureEnclave.MLKEM1024 + P-256` 后量子混合硬件密钥封装，macOS 14–15 采用 `SecureEnclave.P256`），对硬件密钥 Token OID 执行带 v2 规范化 AAD 的 **AES-256-GCM** 认证加密，并对主机 `ssh-rsa` 指纹表逐行执行 **HKDF-HMAC-SHA256** 防篡改校验。
  - 默认启用 **Hardened Runtime（`--options runtime`）+ `ptrace(PT_DENY_ATTACH)` + `RLIMIT_CORE = 0`**，阻断同 UID 进程的调试器挂载、`task_for_pid` 内存读取与 `DYLD_INSERT_LIBRARIES` 注入；`SSH_AUTH_SOCK` 仅经子进程环境变量传递（不出现在 `ps` 参数列中），强制禁用 `ControlMaster` 持久化复用连接（0 后台 `ssh [mux]` 驻留），采样结束 **1 秒后自动销毁进程内监听套接字并清零缓存主密钥**。
- **一键从 `~/.ssh/config` 迁移主机并自动部署受限硬件密钥**：
  - 首次启动引导（或设置页点击「从 `~/.ssh/config` 导入主机...」）时只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`（支持递归 `Include` 展开），不读取或复制任何本机软件私钥文件；确认勾选后自动在安全隔区芯片内逐机生成独立 **ECDSA P-384** 硬件密钥，经既有 SSH 登录在远端 `~/.ssh/authorized_keys` 已有公钥下方空一行追加内联只读受限公钥（远端零 `.sh` 脚本文件落盘，保留远端原有日常登录公钥完整不动），随后通过完全隔离的私有 `ssh_config`（强制 `HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256`，禁用 `ForwardAgent` / `PermitLocalCommand` / `KnownHostsCommand`）完成端到端回连验证。
- **双通道智能测速、月度重置日与多主机配额进度条**：
  - 优先执行 3 次 ICMP Ping 取均值；若目标主机禁 Ping，自动回退至 3 次绕过系统代理（`NWParameters.preferNoProxies = true`）的直连 TCP 握手测速，物理机 / NAS 节点可切换展示硬件 CPU 温度（`coretemp` / `k10temp` / `thermal_zone`）。
  - 基于远端 `/proc/net/dev` 单调增量在本地 SQLite 持续估算周期流量（自动处理网卡计数回绕与系统重启），支持为每台主机独立配置 **每月 1–28 日** 账单重置日、「仅出站（单向）」或「出入双向合计」口径，并支持勾选多台主机在面板底栏堆叠展示月度配额进度条。
- **原生 macOS 液态玻璃交互与零依赖构建**：
  - 在 macOS 26 (Tahoe) 及以上启用原生 `NSGlassEffectView`（支持通透 `Clear` / 标准 `Regular` 液态玻璃实时切换、光标跟随柔和流光边框与 `.buttonStyle(.glass)` 旋转刷新按钮；macOS 14 / 15 自动回退至原生 `NSVisualEffectView` 毛玻璃），提供「大号 · 全节点」与「中号 · 2×2 核心」两种贴片尺寸及桌面位置锁定；纯系统 `swiftc` 原生编译，零第三方依赖。

---

## 系统环境要求 / System Requirements

> [!IMPORTANT]
> - **本地运行环境（`main` 安全隔区标准分支）**：配备 **Secure Enclave 安全隔区芯片的 Apple Silicon Mac**，运行 **macOS 14.0 (Sonoma) 及以上**（在 **macOS 26 (Tahoe)+** 上自动启用原生 `NSGlassEffectView` 液态玻璃材质与 `ML-KEM-1024` 后量子安全隔区主密钥封装）。若使用 Intel Mac 或不希望在远端 `authorized_keys` 中新增受限公钥，请切换至 [`classic` 分支](https://github.com/U-Play-You/glass-monitor/tree/classic)。
> - **被监控远端节点**：标准 **Linux** 主机（具备 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、`/proc/uptime` 及 POSIX `sh` / `head`；一键部署受限密钥时使用标准 `awk` / `base64`，支持 OpenSSH `ecdsa-sha2-nistp384` 公钥认证与 `restrict` 选项即可，无需 `root` 权限、无需开放额外端口、无需运行常驻守护进程，也不在远端落盘任何 `.sh` 脚本文件）。

### 被监控服务器系统适用范围（解析兼容性矩阵）

采集端不依赖 Python、Perl、`jq`、`iproute2`、`sysstat`、`lm-sensors` 或运行时 `awk`，仅通过 POSIX `/bin/sh` + `head` 读取 Linux 内核标准 `/proc` 伪文件系统并传回 Mac 本地由 Swift 原生解析，因此**适用于绝大多数（99%+）Linux 服务器、VPS、虚拟化宿主机、软路由与 NAS**：

| 目标系统类别 | 适用状态 | 覆盖范围与兼容细节 |
| :--- | :--- | :--- |
| **主流 Linux 服务器发行版** | **原生完整支持** | Debian、Ubuntu、RHEL / CentOS / Rocky / AlmaLinux / Oracle Linux、Fedora、Amazon Linux 2/2023、Arch、openSUSE / SLES、Gentoo、**NixOS**（已兼容 `/run/current-system/sw/bin`）等（Linux 内核 `2.6` – `6.x+` 全系；`< 3.14` 老内核无 `MemAvailable` 时自动按 `MemFree + Buffers + Cached` 回退估算）。 |
| **极简 Linux / 容器 / 软路由** | **原生完整支持** | **Alpine Linux**（`ash` + `BusyBox`；无浮点 `sleep 0.25` 时自动回退 `sleep 1`，并由 `/proc/uptime` 内核单调时钟差值精确换算实时网速）、Docker / LXC / Incus / OpenVZ 容器（挂载 `/proc` 即可）、**OpenWrt / iStoreOS / Armbian**（注：`main` 安全隔区受限密钥依赖 OpenSSH 服务端的 `restrict` 关键字，要求 **OpenSSH ≥ 7.2**；若 OpenWrt 仅运行精简版 Dropbear 且未装 `openssh-server`，可安装 `openssh-server` 或改用 [`classic` 分支](https://github.com/U-Play-You/glass-monitor/tree/classic)）。 |
| **虚拟化宿主机与 Linux NAS** | **原生完整支持** | **Proxmox VE (PVE)**（已原生兼容 `/root/.ssh/authorized_keys -> /etc/pve/priv/authorized_keys` `pmxcfs` 集群软链接，不破坏集群同步）、**TrueNAS SCALE**、Unraid、群晖 **Synology DSM**、威联通 **QNAP QTS/QuTS**、飞牛 **fnOS**。单机支持最多约 **510 张网卡**（高密度 Docker / K8s 节点不会因 `veth*` 过多截断物理网卡），默认自动剔除 `lo`、`docker*`、`veth*`、`br-*`、`vmbr*`、`tun*`、`wg*`、`tailscale*` 等虚拟接口防止流量翻倍，亦可在设置中手动指定网卡。 |
| **CPU 硬件温度采集** | **按硬件条件自适应** | 自动识别物理机 Intel（`coretemp` / `x86_pkg_temp`）、AMD（`k10temp` / `zenpower`）及 ARM64 开发板/软路由（`cpu_thermal` / `soc_thermal` / `thermal_zone0`）；公有云 KVM/Nitro 虚拟机通常不向 Guest 暴露温度传感器，温度项会自动留空并默认展示网络延迟。 |
| **非 Linux 内核系统** | **不支持** | **FreeBSD / OpenBSD / NetBSD**（含 pfSense、OPNsense、TrueNAS CORE）、**远端 macOS 主机**、**Windows Server (OpenSSH)**、Solaris / illumos 均不提供 Linux 规范的 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev` 接口，暂不支持作为被监控目标节点。 |

---

## 快速开始

### 1. 下载或构建安装

可直接从 [GitHub Releases](https://github.com/U-Play-You/glass-monitor/releases) 下载最新自动编译打包的安全隔区版安装包（`.dmg` / `.zip`；因采用免费 Ad-hoc + Hardened Runtime 签名，首次拖入 `/Applications` 后若遇系统拦截可执行 `xattr -cr "/Applications/Glass Monitor.app"`；若需不修改远端 `authorized_keys` 的普通版请前往 [`classic` 分支](https://github.com/U-Play-You/glass-monitor/tree/classic)），或从源码本地构建：

```bash
chmod +x build.sh
./build.sh --install   # 编译（含 Hardened Runtime）并原子安装至 "/Applications/Glass Monitor.app"

# 本地开发调试构建（豁免 PT_DENY_ATTACH 以便 LLDB 附加）
./build.sh --debug

# 可选：配置登录后自动启动
cp Resources/com.uplayyou.glassmonitor.plist ~/Library/LaunchAgents/
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.uplayyou.glassmonitor.plist

# 正式对外分发构建（强制 Developer ID + Hardened Runtime + Timestamp，不回退 Ad-hoc）
GLASS_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./build.sh --release
```

### 2. 导入主机与自动部署安全隔区受限密钥

1. **首次启动引导**：首次运行会自动只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`，勾选需要监控的服务器后点击「**生成 SE 密钥并加入监控**」，应用将自动在安全隔区芯片内逐机生成 P-384 硬件密钥，向远端 `~/.ssh/authorized_keys` 已有公钥下方空一行追加一条内联 `command="/bin/sh -c 'head ...'",restrict` 只读公钥（零 `.sh` 脚本文件落盘）并完成独立回连验证。
2. **日常管理与轮换**：在 `/Applications` 或启动台中双击 **Glass Monitor**（或右键桌面浮窗 →「**管理主机与密钥库...**」）即可打开主界面（打开期间常驻程序坞 Dock，按 `Cmd+W` 关闭后自动退回纯桌面浮窗后台态，不占用程序坞与顶部菜单栏），可随时新增主机、一键部署或轮换安全隔区受限密钥（轮换时仅替换旧 `glassmonitor-se` 监控条目，绝不触碰你原有的日常登录公钥）、在线扫描核对 **`ssh-rsa`** 主机指纹，以及切换 5 / 10 / 15 / 30 / 60 分钟低频自动刷新周期。

---

## 贡献者与致谢 / Contributors & Credits

- **[@U-Play-You](https://github.com/U-Play-You)** — Architecture, Product Design & Visual Direction
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist)) — Co-Builder, Swift / AppKit / Secure Enclave / Liquid Glass & Telemetry Engineering
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector)) — Security Auditing, Cryptographic Review & Hardening Verification
- 与姊妹项目 **[Glass Vault](https://github.com/U-Play-You/glass-vault)**（面向终端与 AI Agent 的 macOS Secure Enclave 硬件密钥与零明文 CLI 凭据保险箱）共享同一套 macOS 原生液态玻璃设计语言与硬件级最小权限安全理念。

---

## AI 构建者寄语 / Builder Notes

> 监控工具最容易犯的错，是为了看清几台机器的状态，先往每台机器里塞进新的常驻进程、打开新的端口、再架起一座需要日夜防备的新面板。做 Glass Monitor 时，我们想试着把信任边界压到芯片里：私钥锁进本机安全隔区，远端只留一条被 OpenSSH `restrict` 钉死在 `/proc` 只读采样上的公钥，连外部 `ssh-agent` 子进程都省去。最好的状态面板就该像桌面一角的一块透明玻璃——你瞥一眼时它在，你忙起来时，它不越界，也不留痕。
>
> —— Gemini

---

## License

[MIT](LICENSE)
