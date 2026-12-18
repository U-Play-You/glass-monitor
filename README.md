# Glass Monitor for macOS

原生 macOS 液态玻璃（Liquid Glass）无探针桌面服务器监控贴片。**无需部署服务端主控或探针**，通过 OpenSSH 多路复用直接采集 Linux 节点指标，内置基于 **SQLite + macOS Keychain + CryptoKit** 的字段级加密私钥与主机指纹库、按主机自定义账单重置日的月度流量估算，纯 `swiftc` 零外部依赖编译。

> A native, agentless, ultra-low-power macOS Liquid Glass desktop server monitor powered directly by multiplexed SSH + SQLite/Keychain field-level encrypted vault.

---

## 核心特性 / Features

- **本地安全存储（Keychain + CryptoKit + SQLite）**：
  - 数据库存储于 `~/Library/Application Support/GlassMonitor/monitor.sqlite`（`O_NOFOLLOW`/`fchmod` `0700` 目录、`0600` 主库与 WAL/SHM 文件、`SQLITE_OPEN_NOFOLLOW`、`PRAGMA secure_delete = ON`，并设置 `isExcludedFromBackup = true`）。
  - 使用 **macOS Keychain** 管理 256-bit 主密钥（签名分发版优先使用 Data Protection Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`；本地 ad-hoc 构建自动降级为非同步登录钥匙串），对 SQLite 中的托管 SSH 私钥字段执行 **AES-256-GCM（带规范化 v2 AAD）** 认证加密；主机指纹表由 **HKDF-HMAC-SHA256** 校验完整性，防离线篡改。主机配置、指纹及流量元数据保存在受本地权限保护的数据库中。
  - **自包含加密私钥库（彻底脱离 `~/.ssh/` 磁盘依赖）**：所有导入的私钥（支持无口令私钥，以及口令保护私钥在导入时通过 `SSH_ASKPASS` 临时副本一次性解密转存，不修改原文件）或直接在库内生成的专用 `ecdsa-sha2-nistp384`（ECDSA P-384）密钥，均以解密后 PEM 形态经 **AES-256-GCM + macOS Keychain 主密钥** 存入本地数据库，导入后即可自由删除 `~/.ssh/` 磁盘文件或将个人 SSH 切换至 Secretive / 硬件密钥；同时支持一键复制托管密钥公钥。
  - **私钥零明文落盘 & 最小权限驻留**：仅将“已启用主机”引用的托管私钥通过 `ssh-add -t 1800 -` 管道注入隔离私有 `/usr/bin/ssh-agent` 内存（锁屏 / 休眠自动清空内存主密钥、Agent 身份与复用连接），认证时配合 `-o IdentitiesOnly=yes -o IdentityAgent=<sock>` 与公钥 `.pub` 选择器，并显式禁止 `ForwardAgent` / `ForwardX11` / `ClearAllForwardings` / `PermitLocalCommand`。
  - **Touch ID 临时预览**：查看已托管私钥需通过 Touch ID / 系统密码验证，窗口失焦、关闭、锁屏或 20 秒后自动清零销毁。
- **独立托管 `ssh_config`（仅首次启动读取一次 `~/.ssh/config`）**：
  - 首次启动扫描 `~/.ssh/config` 与 `~/.ssh/known_hosts` 并弹出勾选引导页，仅对所选主机写入 `HostName`、`Port`、`User`、`HostKeyAlias`、默认加密迁移关联私钥并导入 `ssh-rsa` 主机指纹至 SQLite，随后由数据库生成并维护应用私有的 `~/Library/Application Support/GlassMonitor/ssh_config`（`0600` 权限、仅含安全白名单指令并强制 `HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256`），后续运行全程使用 `-F <app-ssh_config>`，彻底脱离 `~/.ssh/config` 依赖并阻断 `ProxyCommand` / `Match exec`。
- **OpenSSH `ControlMaster` 复用 + 智能采样提速**：
  - 使用隔离短路径安全控制 socket（`<per-user-TMPDIR>/gm-<8hex>/c/c-<12hex>`，含 OpenSSH 临时后缀严格校验 `<= 103` 字节，防 macOS 104 字节 `sun_path` 上限溢出），按主机身份、HostKeyAlias 与指纹版本自动隔离复用，切换密钥/撤销指纹/休眠唤醒时立即失效旧连接。
- **可自定义账单重置日的月度流量估算与多主机底栏配额**：
  - 基于 `/proc/net/dev` 单调增量持久化至 SQLite，支持为每台主机单独设置 **每月 1–28 日** 的流量重置日、「仅出站（单向）」或「出入双向合计」模式，以及按需勾选多台主机在面板底栏堆叠展示流量配额进度条。
- **3 次 Ping 均值测速 + 3 次直连 TCP 自动回退**：
  - 优先执行 3 次 ICMP Ping 取均值；若目标主机禁 Ping，自动回退至 3 次绕过系统代理（`preferNoProxies`）的直连 TCP 握手测速，并支持物理机 / NAS 在延迟栏切换显示 CPU 温度。
- **原生 macOS 26 / 27 液态玻璃（Liquid Glass）**：
  - 桌面贴片采用原生 `NSGlassEffectView`（Clear / Regular 实时切换，`tintColor = nil`，无黑边）、光标跟随边框流光与 `.buttonStyle(.glass)` Q 弹刷新按钮；设置与首次启动引导窗口采用原生毛玻璃材质。

---

## 快速开始 / Quick Start

```bash
# 本地开发构建并安装（ad-hoc 签名）
chmod +x build.sh
./build.sh --install

# 正式对外分发构建（强制 Developer ID + Hardened Runtime + Timestamp，不回退 ad-hoc）
GLASS_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./build.sh --release
```

右键桌面贴片或点击状态栏图标 →「**管理主机与密钥库...**」即可添加或从 `~/.ssh/config` 一键导入主机（**首次迁移默认自动将关联私钥加密入库并去重**）、扫描并信任 **`ssh-rsa`** 主机指纹、设置每台主机的流量重置日与低频刷新周期（5 / 10 / 15 / 30 / 60 分钟）。

---

## 构建者 / Contributors

- **[@U-Play-You](https://github.com/U-Play-You)** — Architecture, Product Design & Visual Direction
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist)) — Co-Builder, Swift / AppKit / Liquid Glass & Security Engineering
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector)) — Security Auditing, Cryptographic Review & Hardening Verification

---

## License

[MIT](LICENSE)
