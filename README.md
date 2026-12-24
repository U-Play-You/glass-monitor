<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Monitor Icon" />
</p>

<h1 align="center">Glass Monitor</h1>

<p align="center">
  <b>面向自托管与云服务器用户的 macOS 桌面服务器状态浮窗</b><br />
  不用在服务器上装探针，也不用搭公网监控面板，贴在桌面一角就能随时看清每台机器的状态。<br />
  <sub>Agentless macOS Liquid Glass desktop server monitor powered by an in-process peer-verified SSH agent and self-contained encrypted key vault.</sub>
</p>

<table align="center">
  <tr>
    <th width="50%" align="center">通透液态玻璃 · Clear</th>
    <th width="50%" align="center">标准磨砂液态玻璃 · Regular</th>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="Resources/Preview-Clear.jpg" height="368" alt="Glass Monitor Clear Liquid Glass Preview" />
    </td>
    <td width="50%" align="center">
      <img src="Resources/Preview-Regular.jpg" height="368" alt="Glass Monitor Regular Liquid Glass Preview" />
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <sub>macOS 26 原生液态玻璃桌面贴片：物理机与 PVE 宿主机可显示 CPU 硬件温度（如 <code>49°C</code>、<code>43°C</code>），云主机显示延迟、在线时长、周期流量、CPU / 内存负载及实时网速；右键可随时切换通透与磨砂两种玻璃质感。</sub>
    </td>
  </tr>
</table>

---

## 它解决什么问题？

为了看清几台云服务器或家庭主机的运行状态，传统方案往往要在每台机器上安装常驻探针、开放额外端口，再单独维护一套暴露在公网上的 Web 面板——为了监控机器，反而多出了一整套运维负担和攻击面。

Glass Monitor（`classic` 普通版分支）把节点监控收敛回最朴素、零远端侵入的只读 SSH：

- **服务器零探针、零配置改动**：不在远端安装任何程序或脚本，也**完全不修改服务器的 `~/.ssh/authorized_keys`**，仅在低频轮询时通过只读 SSH 读取 Linux `/proc` 状态并传回 Mac 本地解析。
- **私钥自包含加密入库**：将既有 SSH 私钥（支持 Ed25519、ECDSA P-256/384/521 与 RSA，带口令私钥可一次性解密转存且不修改原文件）加密保存在本地数据库，或直接在库内生成监控专用密钥，导入后彻底脱离 `~/.ssh/` 明文文件依赖。
- **用完即收，后台不留痕迹**：由应用进程内部直接完成调用方校验与多算法签名（仅放行本应用自己拉起的 `/usr/bin/ssh`），不启动外部 `ssh-agent` 子进程，也不挂 `ControlMaster` 长连接，握手结束 1 秒后自动销毁内部套接字并清空内存私钥；关掉管理窗口后自动退回纯桌面浮窗，不占程序坞和顶部菜单栏。

---

## 两个分支怎么选？（`classic` vs. `main`）

> [!NOTE]
> **当前位于 `classic` 普通版分支：直接加密保存本机既有私钥，远端服务器保持 100% 零写入，同时兼容 Apple Silicon 与 Intel Mac。**
>
> 本仓库默认分支为 **[`main`（Apple Silicon 安全隔区版）](https://github.com/U-Play-You/glass-monitor/tree/main)**：私钥由安全隔区芯片生成且物理不可导出，但部署时需在服务器 `~/.ssh/authorized_keys` 已有公钥下方空一行追加一条 `command="...",restrict` 只读公钥。如果你不希望改动远端 `authorized_keys` 或使用 Intel Mac，继续使用当前 **`classic` 分支**即可。除密钥托管与远端部署方式外，所有功能更新、界面改进与问题修复均在双分支同步维护。

| 对比维度 | 当前 `classic` 普通版分支 | [`main` 默认分支（安全隔区版）](https://github.com/U-Play-You/glass-monitor/tree/main) |
| --- | --- | --- |
| **从 `~/.ssh` 导入方式** | 只读解析主机与指纹，将既有软件私钥加密复制进本地数据库 | 只读解析主机与指纹，由安全隔区芯片自动生成每机独立的 P-384 硬件密钥 |
| **远端 `authorized_keys`** | **完全不修改远端 `authorized_keys`** | 在已有公钥下方空一行追加一条内联 `command="...",restrict` 只读公钥（不动原有密钥） |
| **密钥存储与签名** | macOS Keychain 主密钥 + 本地加密 SQLite 私钥库 + 进程内多算法签名 | 安全隔区硬件主密钥封装 + 芯片内硬件签名（私钥物理不可导出） |
| **本地 Agent 隔离** | 进程内内核态父子进程校验（无外部 `ssh-agent` 子进程，握手结束 1 秒后清空内存私钥） | 同级进程内内核态父子进程校验（安全隔区芯片内硬件签名） |
| **机型要求** | Apple Silicon 与 Intel Mac 通用 | 配备安全隔区的 Apple Silicon Mac（M1 及更新芯片） |

---

## 核心特性

- **一键从 `~/.ssh/config` 导入上线**：首次打开自动扫描本机既有 SSH 主机配置、关联私钥与主机公钥指纹（支持 Ed25519 / ECDSA / RSA 及 `Include` 递归展开），勾选后一键加密迁入本地数据库，运行时使用独立生成的白名单 `ssh_config`。
- **macOS 原生液态玻璃贴片**：在 macOS 26 上启用原生液态玻璃材质（支持通透 `Clear` 与标准磨砂 `Regular` 实时切换，macOS 14 / 15 自动回退原生毛玻璃），提供「大号 · 全节点」与「中号 · 2×2 核心」两种尺寸及桌面位置锁定；纯系统 `swiftc` 原生编译，无第三方依赖。
- **双通道智能测速与硬件温度**：优先采用 3 次 ICMP Ping 均值测速；遇到禁 Ping 主机自动切换为绕过系统代理的直连 TCP 握手测速。物理机与虚拟化宿主机可切换展示 CPU 硬件温度。
- **月度账单重置日与流量配额**：基于远端网卡累计字节单调增量统计周期流量（自动过滤容器与隧道虚拟网卡，兼容网卡计数回绕与系统重启），支持按主机设置每月 1–28 日重置日、单向出站或双向合计口径，并在底栏堆叠展示多机配额进度条。
- **本地加密防篡改与锁屏即停**：配置、私钥与主机指纹均以加密与完整性校验方式保存在本地 SQLite 数据库中（自动排除 Time Machine 与 iCloud 备份），查看私钥需经 Touch ID 或系统密码验证并在 20 秒或失焦后自动清零；Mac 锁屏或休眠后立即锁库断连。

---

## 支持的服务器系统

采集端不依赖 Python、Perl、`jq`、`iproute2`、`lm-sensors` 或运行期 `awk`，仅通过 POSIX `/bin/sh` + `head` 读取 Linux `/proc` 状态并由 Mac 本地 Swift 解析，覆盖 **99% 以上的 Linux 服务器、软路由与 NAS**：

| 目标系统类别 | 支持情况 | 覆盖范围与说明 |
| --- | --- | --- |
| **主流 Linux 发行版** | **完整支持** | Debian、Ubuntu、RHEL / CentOS / Rocky / AlmaLinux、Fedora、Amazon Linux、Arch、openSUSE、Gentoo、NixOS 等（Linux `2.6` – `6.x+` 全系内核，自动兼容 `< 3.14` 老内核内存统计）。 |
| **极简系统、容器与软路由** | **完整支持** | Alpine Linux（`BusyBox` 无浮点 `sleep` 时自动按 `/proc/uptime` 内核时钟差精确换算网速）、Docker / LXC / OpenVZ 容器、OpenWrt / iStoreOS / Armbian（`classic` 分支对 OpenSSH 与精简版 Dropbear 均直接兼容）。 |
| **虚拟化宿主机与 Linux NAS** | **完整支持** | Proxmox VE、TrueNAS SCALE、Unraid、群晖 DSM、威联通 QTS/QuTS、飞牛 fnOS；单机支持最多约 510 张网卡，自动排除 `docker*`、`veth*`、`vmbr*`、`wg*` 等虚拟接口，也可手动指定网卡。 |
| **CPU 硬件温度** | **按硬件自适应** | 自动识别 Intel（`coretemp`）、AMD（`k10temp` / `zenpower`）及 ARM64 设备（`cpu_thermal` / `thermal_zone0`）；不暴露温度传感器的云服务器自动留空并显示网络延迟。 |
| **非 Linux 内核系统** | **不支持** | FreeBSD / OpenBSD（含 pfSense、OPNsense、TrueNAS CORE）、远端 macOS 主机、Windows Server 因无 Linux `/proc` 接口，暂不支持作为被监控目标。 |

---

## 运行要求

- **机型**：Apple Silicon 与 Intel Mac 通用。
- **系统**：macOS 14.0 (Sonoma) 及以上（推荐 macOS 26 Tahoe 及以上以获得原生液态玻璃界面；源码编译需安装 Xcode 或 Command Line Tools）。
- **被监控服务器**：开启 SSH 公钥认证的 Linux 主机（无需 `root` 权限，无需开放额外端口）。

---

## 快速开始

### 1. 构建并安装 Glass Monitor（Classic 普通版）

克隆本仓库的 `classic` 分支，在本地一键编译并安装至 `/Applications`（即包含最新的进程内多算法强校验 Agent）：

```bash
git clone -b classic https://github.com/U-Play-You/glass-monitor.git
cd glass-monitor
chmod +x build.sh
./build.sh --install   # 编译并安装到 /Applications/Glass Monitor.app
```

> 也可前往 [GitHub Releases](https://github.com/U-Play-You/glass-monitor/releases/tag/v1.0.0) 下载早期 `v1.0.0` Classic 预编译包；若首次打开被系统提示拦截，可在终端运行一次 `xattr -cr "/Applications/Glass Monitor.app"`。

### 2. 导入服务器与密钥

首次启动会自动只读扫描一次 `~/.ssh/config` 与 `~/.ssh/known_hosts`，勾选需要监控的 Linux 服务器后确认，即可将主机连接参数、关联私钥与主机公钥指纹（Ed25519 / ECDSA / RSA）一次性加密迁入本地数据库（带口令的私钥可在设置页输入一次口令解密转存，不会修改磁盘原文件）。

### 3. 日常管理

- **打开与隐藏管理窗口**：在 `/Applications` 中双击 **Glass Monitor**（或右键桌面浮窗 → **「管理主机与密钥库...」**）即可打开主界面；窗口打开期间显示在程序坞 Dock，按 `Cmd+W` 关闭后自动退回纯桌面浮窗，不占用程序坞与顶部菜单栏。
- **常用操作**：在管理窗口中可新增主机、在库内直接生成监控专用 ECDSA P-384 密钥（可为远端公钥附加 `no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty` 限制用途）、扫描核验主机公钥指纹（Ed25519 / ECDSA / RSA）、设置每月流量重置日与配额，或调整 `5 / 10 / 15 / 30 / 60` 分钟刷新周期。

### 4. 配置开机自启（可选）

```bash
cp Resources/com.uplayyou.glassmonitor.plist ~/Library/LaunchAgents/
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.uplayyou.glassmonitor.plist
```

---

## 相关项目

- **[Glass Vault](https://github.com/U-Play-You/glass-vault)**：面向终端与 AI Agent 的 macOS 密钥与 CLI 凭据管理工具，让 Claude Code、Codex、Cursor 等 AI 工具在受控租约与代理沙盒内安全调用 SSH、Git 与云厂商 CLI，永远碰不到真实私钥和明文凭据。

---

## 致谢与参与构建

- **[@U-Play-You](https://github.com/U-Play-You)**：架构设计、产品定义与视觉方向
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist))：Swift / AppKit 界面实现与采集解析构建
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector))：安全审计、密码学审查与加固验证

---

## 构建者手记

> 很多监控工具为了看清几台机器的状态，往往要先往每台机器里塞进常驻进程、打开新端口，再架起一套需要额外设防的面板。做 Glass Monitor 时，我们只想把链路收窄：远端不装采集程序，本地私钥加密入库，连外部 `ssh-agent` 子进程也一并省去，只由进程内对端校验通道按需签名并在一秒后静默回收。平时贴在桌面一角，瞥一眼就有数，忙起来时既不占地方，也不多留接口。
>
> <sub>Gemini</sub>

---

## License

[MIT](LICENSE)
