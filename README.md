<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Monitor Icon" />
</p>

<h1 align="center">Glass Monitor</h1>

<p align="center">
  <b>面向自托管与云服务器用户的 macOS 桌面服务器状态浮窗</b><br />
  无需在远端部署常驻进程或暴露监控面板，依托本机 Apple Silicon 安全隔区硬件私钥与受限只读 SSH 拉取 Linux 节点指标！<br />
  <sub>Agentless macOS desktop server monitor using Apple Silicon Secure Enclave P-384 keys, an in-process peer-verified SSH agent, and restricted read-only OpenSSH.</sub>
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

> [!WARNING]
> **分支选择说明：`main`（默认安全隔区分支）需要向远端 `~/.ssh/authorized_keys` 追加一条受限只读公钥！**
>
> - **`main` 分支（Apple Silicon 安全隔区版）的密钥与远端改动边界**：
>   1. **本机硬件密钥隔离**：从 `~/.ssh/config` 导入主机时，只读取主机连接参数与指纹，不读取也不复制本机 `~/.ssh` 原有的私钥文件，而是由本机 Apple Silicon 安全隔区（Secure Enclave）为每台服务器生成一对独立的 `ecdsa-sha2-nistp384` 硬件密钥。私钥保存在安全隔区内不可导出，经应用进程内的对端校验通道完成签名，不启动外部 `ssh-agent` 子进程。
>   2. **远端无脚本落盘，但需向 `authorized_keys` 追加受限条目**：应用不会在服务器上创建 `.sh` 脚本或后台进程，也不会修改你原有的日常登录公钥；但在部署时需通过本机既有 SSH 登录，在目标服务器 `~/.ssh/authorized_keys` 已有公钥下方空一行，追加一条仅允许 `head` 读取 `/proc` 与温度状态文件的内联受限公钥（原始文本传回 Mac 本地由 Swift 解析）：
>      ```text
>      ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... your-existing-login-key
>
>      command="/bin/sh -c 'PATH=/usr/bin:/bin:/run/current-system/sw/bin:${PATH:-}; head -n 1 /proc/stat /proc/uptime 2>/dev/null; head -n 512 /proc/net/dev /dev/null 2>/dev/null; case ${SSH_ORIGINAL_COMMAND:-} in *fast*) ;; *) sleep 0.25 2>/dev/null || sleep 1; echo ===GM2===; head -n 1 /proc/stat /proc/uptime 2>/dev/null; head -n 512 /proc/net/dev /dev/null 2>/dev/null;; esac; echo ===GM3===; head -n 40 /proc/uptime /proc/meminfo /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp1_input /sys/class/thermal/thermal_zone0/temp 2>/dev/null; :'",restrict ecdsa-sha2-nistp384 AAAAE2VjZHNh... glassmonitor-se
>      ```
> - **如果不希望修改服务器的 `~/.ssh/authorized_keys`**（倾向于将本机 `~/.ssh` 既有私钥加密复制进本地数据库、远端保持零写入），或使用的是无安全隔区的 Intel Mac，请切换到 [`classic` 普通版分支](https://github.com/U-Play-You/glass-monitor/tree/classic)，或直接下载 [`v1.0.0` Classic 发行版](https://github.com/U-Play-You/glass-monitor/releases/tag/v1.0.0)！
> - **双分支同步维护**：除安全隔区硬件签名及远端受限密钥生成与部署相关逻辑外，其余功能更新、界面交互改进与问题修复均在 `main` 与 `classic` 分支同步落实。

| 对比维度 | `main` 默认分支（安全隔区版） | [`classic` 普通版分支](https://github.com/U-Play-You/glass-monitor/tree/classic) |
| :--- | :--- | :--- |
| **从 `~/.ssh` 导入方式** | 只读解析主机与指纹，由安全隔区生成独立 P-384 硬件密钥，不复制本地软件私钥 | 只读解析主机与指纹，将既有软件私钥经 `AES-256-GCM` 加密保存至本地 SQLite |
| **远端服务器改动** | 不落盘 `.sh` 脚本，需在 `~/.ssh/authorized_keys` 已有公钥下方空一行追加内联 `command="/bin/sh -c 'head ...'",restrict` 只读公钥，不影响原有登录公钥 | 不修改远端 `~/.ssh/authorized_keys` |
| **主密钥与私钥存储** | Apple Silicon 安全隔区硬件封装（macOS 26+ `ML-KEM-1024 + P-256` / `master-key.se`）与芯片内 P-384 签名 | macOS Keychain 256-bit 主密钥 + SQLite `AES-256-GCM` 软件私钥库 |
| **本地 Agent 隔离** | 进程内 `LOCAL_PEERPID` 与父进程链内核校验，无外部 `ssh-agent` 子进程，仅放行本应用直属 `/usr/bin/ssh`，配合 Hardened Runtime 与 `PT_DENY_ATTACH`（安全隔区芯片内签名） | 同级进程内 `LOCAL_PEERPID` 与父进程链内核校验，无外部 `ssh-agent` 子进程，仅放行本应用直属 `/usr/bin/ssh`，配合 Hardened Runtime 与 `PT_DENY_ATTACH`（进程内多算法签名，握手结束 1 秒后销毁套接字并清空内存私钥） |
| **硬件要求** | 配备安全隔区的 Apple Silicon Mac（macOS 14.0+，推荐 macOS 26+） | Apple Silicon 与 Intel Mac 通用（macOS 14.0+） |

---

## 工作方式

常见的服务器监控方案通常要在每台机器上部署常驻探针、开放采集端口，再单独维护一套暴露在公网上的 Web 面板；为了观察机器状态，反而引入了额外的维护成本与暴露面。Glass Monitor（`main` 分支）省去了远端探针与中心面板，仅用本机 Apple Silicon 安全隔区配合 OpenSSH 的 `restrict` 受限机制完成只读采集：

1. **私钥留在安全隔区内**：每台被监控服务器的 `ecdsa-sha2-nistp384` 私钥在安全隔区内生成并驻留，采用 `unlockedDevice` 策略：设备解锁状态下后台静默轮询不弹窗，锁屏或休眠后硬件层停止签名，应用内存中不存在可导出的 SSH 私钥标量。
2. **远端无脚本落盘与协议层只读限制**：不在远端服务器存放 `.sh` 脚本，仅在 `~/.ssh/authorized_keys` 中追加一条带 `command="/bin/sh -c 'head ...'",restrict` 约束的公钥。OpenSSH 服务端在协议层直接禁止分配 PTY、禁止端口 / X11 / Agent 转发，并拒绝执行预设 `head` 读取 `/proc` 与 `hwmon` 以外的任何命令；原始文本传回 Mac 后由本地 Swift 代码解析。
3. **进程内对端校验签名**：不依赖外部 `/usr/bin/ssh-agent` 或 `/usr/bin/ssh-add` 子进程，改用进程内 Unix Domain Socket 服务，通过 XNU 内核 `LOCAL_PEERCRED`、`LOCAL_PEERPID`、`proc_pidpath == "/usr/bin/ssh"` 及 `KERN_PROC_PID` 父进程链核验，只允许当前 `Glass Monitor` 进程直接拉起的 `/usr/bin/ssh` 子进程请求签名，拒绝同用户下其他应用的连接！

---

## 设计与实现

- **本地加密数据库**：数据保存在 `~/Library/Application Support/GlassMonitor/monitor.sqlite`，以 `O_NOFOLLOW` 打开并将目录权限设为 `0700`、主库及 WAL/SHM 文件设为 `0600`，开启 `PRAGMA secure_delete = ON`，同时排除 Time Machine 与 iCloud 备份。256-bit 数据库主密钥由安全隔区直接封装于 `master-key.se`（macOS 26+ 启用 `SecureEnclave.MLKEM1024 + P-256` 后量子混合密钥封装，macOS 14–15 使用 `SecureEnclave.P256`），对硬件密钥 Token OID 执行带 v2 规范化 AAD 的 `AES-256-GCM` 认证加密，并对主机 `ssh-rsa` 指纹表逐行计算 `HKDF-HMAC-SHA256` 防篡改校验值。
- **进程加固与短连接生命周期**：默认启用 Hardened Runtime（`--options runtime`）、`ptrace(PT_DENY_ATTACH)` 与 `RLIMIT_CORE = 0`，阻断同 UID 进程的调试器挂载、`task_for_pid` 内存读取与 `DYLD_INSERT_LIBRARIES` 注入。`SSH_AUTH_SOCK` 仅经子进程环境变量传递，不出现在 `ps` 参数列中；禁用 `ControlMaster` 连接复用以避免后台残留 `ssh [mux]`，采样结束 1 秒后自动关闭进程内监听套接字并清零缓存主密钥。
- **从 `~/.ssh/config` 导入主机并部署受限密钥**：首次启动或点击「从 `~/.ssh/config` 导入主机...」时，只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`（支持递归展开 `Include`），不读取本机软件私钥。确认勾选后，安全隔区逐机生成独立的 ECDSA P-384 硬件密钥，通过既有 SSH 登录向远端 `~/.ssh/authorized_keys` 追加内联只读受限公钥，再经隔离的私有 `ssh_config`（限定 `HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256`，禁用 `ForwardAgent`、`PermitLocalCommand` 与 `KnownHostsCommand`）完成端到端回连验证。
- **双通道延迟测速与月度流量配额**：优先执行 3 次 ICMP Ping 取均值；若目标主机禁 Ping，自动回退至 3 次绕过系统代理（`NWParameters.preferNoProxies = true`）的直连 TCP 握手测速，物理机与 NAS 节点可切换显示硬件 CPU 温度（`coretemp`、`k10temp`、`thermal_zone`）。本地 SQLite 基于远端 `/proc/net/dev` 单调增量累计周期流量，自动处理网卡计数回绕与系统重启，支持按主机独立设置每月 1–28 日账单重置日、选择「仅出站（单向）」或「出入双向合计」口径，并可在面板底栏堆叠展示多台主机的月度配额进度条。
- **macOS 桌面浮窗与无依赖构建**：在 macOS 26 (Tahoe) 及以上启用 `NSGlassEffectView`（支持通透 `Clear` 与标准 `Regular` 两种玻璃材质切换、光标跟随流光边框与 `.buttonStyle(.glass)` 旋转刷新按钮；macOS 14 / 15 自动回退至 `NSVisualEffectView` 毛玻璃），提供「大号 · 全节点」与「中号 · 2×2 核心」两种贴片尺寸及桌面位置锁定；纯系统 `swiftc` 编译，无第三方依赖。

---

## 环境要求

> [!IMPORTANT]
> - **本地运行环境（`main` 分支）**：配备安全隔区（Secure Enclave）的 Apple Silicon Mac，系统版本为 macOS 14.0 (Sonoma) 及以上；在 macOS 26 (Tahoe)+ 上自动启用 `NSGlassEffectView` 液态玻璃材质与 `ML-KEM-1024` 后量子安全隔区主密钥封装。若使用 Intel Mac 或不希望改动远端 `authorized_keys`，请切换至 [`classic` 分支](https://github.com/U-Play-You/glass-monitor/tree/classic)。
> - **被监控远端节点**：提供 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、`/proc/uptime` 及 POSIX `sh`、`head` 的 Linux 主机。一键部署受限密钥时使用标准 `awk` 与 `base64`，服务端支持 OpenSSH `ecdsa-sha2-nistp384` 公钥认证与 `restrict` 选项即可，无需 `root` 权限、无需开放额外端口，也不在远端运行守护进程或落盘 `.sh` 脚本。

### 远端系统兼容性

采集命令不依赖 Python、Perl、`jq`、`iproute2`、`sysstat`、`lm-sensors` 或运行期 `awk`，仅通过 POSIX `/bin/sh` 与 `head` 读取 Linux 内核 `/proc` 伪文件系统，回传至 Mac 本地由 Swift 解析：

| 目标系统类别 | 支持情况 | 覆盖范围与兼容细节 |
| :--- | :--- | :--- |
| **主流 Linux 发行版** | **完整支持** | Debian、Ubuntu、RHEL / CentOS / Rocky / AlmaLinux / Oracle Linux、Fedora、Amazon Linux 2/2023、Arch、openSUSE / SLES、Gentoo、NixOS（兼容 `/run/current-system/sw/bin`）等，覆盖 Linux 内核 `2.6` 至 `6.x+`；`< 3.14` 旧内核无 `MemAvailable` 时自动按 `MemFree + Buffers + Cached` 回退估算。 |
| **极简发行版、容器与软路由** | **完整支持** | Alpine Linux（`ash` + `BusyBox`；不支持浮点 `sleep 0.25` 时回退 `sleep 1`，由 `/proc/uptime` 内核单调时钟差值换算实时网速）、挂载 `/proc` 的 Docker / LXC / Incus / OpenVZ 容器、OpenWrt / iStoreOS / Armbian（`main` 分支受限密钥依赖 OpenSSH 服务端的 `restrict` 关键字，要求 OpenSSH ≥ 7.2；若仅运行 Dropbear 且未安装 `openssh-server`，可安装 `openssh-server` 或改用 [`classic` 分支](https://github.com/U-Play-You/glass-monitor/tree/classic)）。 |
| **虚拟化宿主机与 Linux NAS** | **完整支持** | Proxmox VE（PVE，兼容 `/root/.ssh/authorized_keys -> /etc/pve/priv/authorized_keys` 集群软链接，不破坏 `pmxcfs` 同步）、TrueNAS SCALE、Unraid、群晖 Synology DSM、威联通 QNAP QTS/QuTS、飞牛 fnOS。单机支持最多约 510 张网卡，避免高密度 Docker / K8s 节点因 `veth*` 过多截断物理网卡；默认剔除 `lo`、`docker*`、`veth*`、`br-*`、`vmbr*`、`tun*`、`wg*`、`tailscale*` 等虚拟接口以防流量重复计算，也可手动指定统计网卡。 |
| **CPU 硬件温度采集** | **按硬件支持** | 自动识别物理机 Intel（`coretemp` / `x86_pkg_temp`）、AMD（`k10temp` / `zenpower`）及 ARM64 开发板或软路由（`cpu_thermal` / `soc_thermal` / `thermal_zone0`）。公有云 KVM / Nitro 虚拟机通常不向 Guest 暴露温度传感器，对应字段会留空并默认展示网络延迟。 |
| **非 Linux 内核系统** | **不支持** | FreeBSD / OpenBSD / NetBSD（含 pfSense、OPNsense、TrueNAS CORE）、远端 macOS 主机、Windows Server (OpenSSH)、Solaris / illumos 未提供 Linux 规范的 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev` 接口，暂不支持作为被监控目标。 |

---

## 快速开始

### 1. 下载或构建安装

可前往 [GitHub Releases](https://github.com/U-Play-You/glass-monitor/releases) 下载预编译的安全隔区版安装包（`.dmg` 或 `.zip`）。预编译包采用免费 Ad-hoc + Hardened Runtime 签名，首次拖入 `/Applications` 后如遇系统拦截，可在终端执行 `xattr -cr "/Applications/Glass Monitor.app"`。若需不改动远端 `authorized_keys` 的普通版，请前往 [`classic` 分支](https://github.com/U-Play-You/glass-monitor/tree/classic)。也可从源码本地构建：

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

### 2. 导入主机与部署受限密钥

1. **首次启动引导**：首次运行会只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`。勾选目标服务器后点击「**生成 SE 密钥并加入监控**」，应用会在安全隔区内逐机生成 P-384 硬件密钥，向远端 `~/.ssh/authorized_keys` 已有公钥下方空一行追加内联 `command="/bin/sh -c 'head ...'",restrict` 只读公钥，并执行独立回连验证。
2. **日常管理与密钥轮换**：在 `/Applications` 中双击 **Glass Monitor**，或右键桌面浮窗选择「**管理主机与密钥库...**」即可打开管理窗口（窗口打开期间显示在程序坞 Dock，按 `Cmd+W` 关闭后退回纯桌面浮窗态，不占用程序坞与菜单栏）。在管理窗口中可新增主机、部署或轮换安全隔区受限密钥（轮换仅替换旧的 `glassmonitor-se` 条目，不动原有登录公钥）、在线扫描核对 `ssh-rsa` 主机指纹，以及切换 5 / 10 / 15 / 30 / 60 分钟自动刷新周期。

---

## 相关项目

- **[Glass Vault](https://github.com/U-Play-You/glass-vault)**：面向终端与 AI Agent 的 macOS 安全隔区密钥与 CLI 凭据管理工具。SSH 私钥在安全隔区内生成与签名，通用 CLI 凭据封装在隐藏内存盘沙盒中按租约隔离调用。

---

## 致谢与参与构建

- **[@U-Play-You](https://github.com/U-Play-You)**：架构设计、产品定义与视觉方向
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist))：Swift / AppKit、安全隔区集成与采集解析实现
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector))：安全审计、密码学审查与加固验证

---

## 构建者手记

> 很多监控工具为了看清几台机器的状态，往往要先往每台机器里塞进常驻进程、打开新端口，再架起一套需要额外设防的面板。做 Glass Monitor 时，我们只想把链路收窄：私钥留在安全隔区，远端只放一条被 OpenSSH `restrict` 限定在 `/proc` 只读采样的公钥，连外部 `ssh-agent` 子进程也一并省去。平时放在桌面一角，需要时看一眼数据，不忙的时候不占资源，也不多留接口！
>
> <sub>Gemini</sub>

---

## License

[MIT](LICENSE)
