import AppKit
import LocalAuthentication
import SwiftUI

public enum SettingsTab: String, CaseIterable {
    case hosts
    case vault

    var title: String {
        switch self {
        case .hosts: return "主机与刷新"
        case .vault: return "安全隔区密钥与指纹"
        }
    }
}

@MainActor
public final class SettingsEditorViewModel: ObservableObject {
    @Published public var activeTab: SettingsTab = .hosts {
        didSet {
            if activeTab != .vault {
                clearSensitiveState()
            }
        }
    }
    @Published public var servers: [ServerConfig]
    @Published public var settings: AppSettings
    @Published public var selectedServerId: String?
    @Published public var managedKeys: [ManagedSSHKey]
    @Published public var fingerprints: [TrustedHostFingerprint]
    @Published public var scannedDiffs: [ScannedFingerprintDiff] = []
    @Published public var expectedFingerprintInput: String = ""
    @Published public var scanHostInput: String = ""
    @Published public var scanPortInput: String = "22"
    @Published public var keyImportName: String = ""
    @Published public var revealedPEMPreview: String? = nil
    @Published public var revealedKeyName: String? = nil
    @Published public var statusMessage: String?
    @Published public var isBusy: Bool = false
    @Published public var importSheetVM: OnboardingImportViewModel? = nil

    public var isWindowVisible: Bool = false
    public var isAuthenticatingBiometrics: Bool { activeAuthContext != nil }
    public var onBringWindowToFront: (() -> Void)?
    public var onServersMutatedInPlace: (([ServerConfig]) -> Void)?
    public var onTrafficReset: (() -> Void)?

    private var scannedTrustRevision: Int?
    private var activeAuthContext: LAContext?
    private var activeAuthRequestId: UUID?
    private var previewAutoHideWork: DispatchWorkItem?
    private let onApply: ([ServerConfig], AppSettings) -> Void

    public init(
        servers: [ServerConfig],
        settings: AppSettings,
        onApply: @escaping ([ServerConfig], AppSettings) -> Void
    ) {
        self.servers = servers
        self.settings = settings
        self.selectedServerId = servers.first?.id
        self.managedKeys = MonitorDatabase.shared.listManagedKeys()
        do {
            self.fingerprints = try MonitorDatabase.shared.listVerifiedHostFingerprints()
        } catch {
            self.fingerprints = []
            self.statusMessage = error.localizedDescription
        }
        self.onApply = onApply
    }

    public func reloadFromDatabase() {
        clearSensitiveState()
        self.servers = MonitorDatabase.shared.loadServers()
        self.settings = MonitorDatabase.shared.loadSettings()
        self.managedKeys = MonitorDatabase.shared.listManagedKeys()
        do {
            self.fingerprints = try MonitorDatabase.shared.listVerifiedHostFingerprints()
        } catch {
            self.fingerprints = []
            self.statusMessage = error.localizedDescription
        }
        if let sel = selectedServerId, servers.contains(where: { $0.id == sel }) {
            // keep
        } else {
            self.selectedServerId = servers.first?.id
        }
    }

    public func handleWindowResignKey() {
        guard !isAuthenticatingBiometrics else { return }
        clearSensitiveState()
    }

    public func clearSensitiveState() {
        previewAutoHideWork?.cancel()
        previewAutoHideWork = nil
        activeAuthContext?.invalidate()
        activeAuthContext = nil
        activeAuthRequestId = nil
        revealedPEMPreview = nil
        revealedKeyName = nil
        scannedDiffs = []
        scannedTrustRevision = nil
        expectedFingerprintInput = ""
    }

    public var selectedIndex: Int? {
        guard let id = selectedServerId else { return nil }
        return servers.firstIndex { $0.id == id }
    }

    public func managedKey(for server: ServerConfig) -> ManagedSSHKey? {
        guard let kid = server.managedKeyId, !kid.isEmpty else { return nil }
        return managedKeys.first { $0.id == kid }
    }

    public var hasKeyChangeWarning: Bool {
        scannedDiffs.contains(where: \.isKeyChanged)
    }

    // MARK: - Server Actions

    public func addNewServer() {
        let idx = servers.count + 1
        let item = ServerConfig(
            sortOrder: servers.count,
            name: "Server-\(idx)",
            sshHost: "",
            isCore: servers.count < 4,
            enabled: true,
            billingResetDay: 1
        )
        servers.append(item)
        selectedServerId = item.id
        statusMessage = "已添加新主机，填写 SSH 别名或 IP 后点击「部署 SE 受限密钥」即可完成硬件密钥配置"
    }

    public func importFromSSHConfig() {
        isBusy = true
        statusMessage = "正在扫描 ~/.ssh/config..."
        let existingKeys = Set(servers.map { $0.sshHost.lowercased() })
        Task { [weak self] in
            guard let self else { return }
            let candidates = await Task.detached(priority: .userInitiated) {
                await SSHKeyMigrator.discoverCandidatesFromUserSSHConfig()
            }.value
            self.isBusy = false
            guard !candidates.isEmpty else {
                self.statusMessage = "未在 ~/.ssh/config 中发现可导入的 Host 条目"
                return
            }
            let vm = OnboardingImportViewModel(
                candidates: candidates,
                existingHostKeys: existingKeys,
                isFirstLaunch: false,
                onConfirm: { [weak self] selectedItems, importFingerprints, _ in
                    guard let self else { return }
                    self.importSheetVM = nil
                    self.applySelectedImport(selectedItems, importFingerprints: importFingerprints)
                },
                onCancel: { [weak self] in
                    self?.importSheetVM = nil
                    self?.statusMessage = "已取消从 ~/.ssh/config 导入"
                }
            )
            self.importSheetVM = vm
            self.statusMessage = "已扫描到 \(candidates.count) 台主机，请勾选需要导入并自动部署安全隔区密钥的服务器"
        }
    }

    private func applySelectedImport(
        _ pickedItems: [OnboardingHostItem],
        importFingerprints: Bool
    ) {
        guard !pickedItems.isEmpty else { return }
        var merged = servers
        var existing = Set(merged.map { $0.sshHost.lowercased() })
        var addedIds: Set<String> = []
        var added = 0
        for picked in pickedItems {
            let item = picked.server
            let key = item.sshHost.lowercased()
            if !existing.contains(key) {
                var copy = item
                copy.sortOrder = merged.count
                copy.isCore = merged.count < 4
                merged.append(copy)
                existing.insert(key)
                addedIds.insert(copy.id)
                added += 1
            }
        }
        let candidateFPs = pickedItems.flatMap(\.detectedFingerprints)
        let currentSettings = settings
        isBusy = true
        statusMessage = "正在导入主机、写入指纹，并在安全隔区生成独立 P-384 硬件密钥上传至远端 authorized_keys..."
        let snapshotServers = merged

        Task { [weak self] in
            guard let self else { return }
            var finalServers = snapshotServers
            var importedFPs = 0
            var fpError: String? = nil
            if importFingerprints && !candidateFPs.isEmpty {
                do {
                    importedFPs = try await Task.detached(priority: .userInitiated) {
                        try SSHKeyMigrator.importKnownHostsFingerprints(candidateFPs)
                    }.value
                } catch {
                    fpError = error.localizedDescription
                }
            }

            var seDeployedCount = 0
            var seFailedReasons: [String] = []
            if HardwareSEP384.isAvailable {
                let targets = finalServers.filter { addedIds.contains($0.id) }
                if !targets.isEmpty {
                    let allSnap = finalServers
                    let batch = await Task.detached(priority: .userInitiated) {
                        await SSHKeyProvisioner.provisionHardwareSEKeysBatch(
                            for: targets,
                            allServers: allSnap,
                            settings: currentSettings
                        )
                    }.value
                    let updatedById = Dictionary(uniqueKeysWithValues: batch.servers.map { ($0.id, $0) })
                    for i in finalServers.indices {
                        if let u = updatedById[finalServers[i].id] {
                            finalServers[i] = u
                        }
                    }
                    seDeployedCount = batch.succeededNames.count
                    seFailedReasons = batch.failedReasons

                    let sanitizedSubset: [ServerConfig] = finalServers.enumerated().compactMap { idx, srv in
                        guard addedIds.contains(srv.id) else { return nil }
                        return Self.sanitizeServerForPersistence(srv, sortOrder: idx)
                    }
                    let replacedIds = batch.replacedLocalKeyIds
                    let persistedList: [ServerConfig] = (try? await Task.detached(priority: .userInitiated) {
                        try MonitorDatabase.shared.upsertServersSubset(sanitizedSubset)
                        SSHKeyProvisioner.pruneUnreferencedReplacedKeys(replacedIds)
                        return MonitorDatabase.shared.loadServers()
                    }.value) ?? finalServers
                    self.onApply(persistedList, currentSettings)
                }
            }

            self.servers = finalServers
            self.managedKeys = MonitorDatabase.shared.listManagedKeys()
            if let fps = try? MonitorDatabase.shared.listVerifiedHostFingerprints() {
                self.fingerprints = fps
            }
            if self.selectedServerId == nil {
                self.selectedServerId = self.servers.first?.id
            }

            var parts: [String] = []
            if added > 0 { parts.append("已导入 \(added) 台主机") }
            if seDeployedCount > 0 { parts.append("自动生成并部署 \(seDeployedCount) 台安全隔区 P-384 受限密钥") }
            if importedFPs > 0 { parts.append("导入 \(importedFPs) 条主机指纹") }
            if let fpErr = fpError { parts.append("指纹导入失败（\(fpErr)）") }
            if !seFailedReasons.isEmpty { parts.append("待手动重试 \(seFailedReasons.count) 台：\(seFailedReasons.joined(separator: "；"))") }
            self.statusMessage = parts.isEmpty ? "无可更新项" : parts.joined(separator: "，")
            self.isBusy = false
        }
    }

    public func deleteSelectedServer() {
        guard let idx = selectedIndex else { return }
        servers.remove(at: idx)
        if servers.isEmpty {
            selectedServerId = nil
        } else {
            selectedServerId = servers[min(idx, servers.count - 1)].id
        }
        statusMessage = "已删除所选主机（点击「保存并立即刷新」生效）"
    }

    public func moveSelectedServer(offset: Int) {
        guard let idx = selectedIndex else { return }
        let target = idx + offset
        guard target >= 0 && target < servers.count else { return }
        let item = servers.remove(at: idx)
        servers.insert(item, at: target)
        selectedServerId = item.id
    }

    public func testSelectedServer() {
        guard let idx = selectedIndex else { return }
        let server = servers[idx]
        guard SSHInputValidator.isSafeHostOrAlias(server.sshHost) else {
            statusMessage = "SSH 主机格式不合法或为空"
            return
        }
        isBusy = true
        statusMessage = "正在通过独立 SSH 连接探测 \(server.name) (\(server.sshHost))..."
        let currentSettings = settings
        Task { [weak self] in
            guard let self else { return }
            let res = await SSHTelemetryClient.shared.testConnection(server: server, settings: currentSettings)
            self.statusMessage = res.summary
            self.isBusy = false
        }
    }

    public func provisionSESelectedServer() {
        guard let idx = selectedIndex else { return }
        let server = servers[idx]
        guard SSHInputValidator.isSafeHostOrAlias(server.sshHost.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            statusMessage = "请先填写合法的 SSH 主机标识 / 别名"
            return
        }
        guard HardwareSEP384.isAvailable else {
            statusMessage = "当前设备不支持 Apple Silicon 安全隔区（Secure Enclave），请使用 classic 普通版分支"
            return
        }
        isBusy = true
        statusMessage = "正在为「\(server.name)」生成安全隔区 P-384 硬件密钥并向远端 authorized_keys 部署受限只读公钥..."
        let allSnap = servers
        let currentSettings = settings

        Task { [weak self] in
            guard let self else { return }
            do {
                let res = try await Task.detached(priority: .userInitiated) {
                    try await SSHKeyProvisioner.provisionHardwareSEKey(
                        for: server,
                        allServers: allSnap,
                        settings: currentSettings
                    )
                }.value
                let liveOrder = self.servers.firstIndex(where: { $0.id == server.id }) ?? idx
                let sanitized = Self.sanitizeServerForPersistence(res.server, sortOrder: liveOrder) ?? res.server
                if let liveIdx = self.servers.firstIndex(where: { $0.id == server.id }) {
                    self.servers[liveIdx] = sanitized
                }
                let replacedSet: Set<String> = res.replacedLocalKeyId.map { [$0] } ?? []
                let persistedList: [ServerConfig] = try await Task.detached(priority: .userInitiated) {
                    try MonitorDatabase.shared.upsertSingleServer(sanitized)
                    SSHKeyProvisioner.pruneUnreferencedReplacedKeys(replacedSet)
                    return MonitorDatabase.shared.loadServers()
                }.value
                self.managedKeys = MonitorDatabase.shared.listManagedKeys()
                if let fps = try? MonitorDatabase.shared.listVerifiedHostFingerprints() {
                    self.fingerprints = fps
                }
                self.onApply(persistedList, currentSettings)
                self.statusMessage = "✅ 已为「\(sanitized.name)」部署安全隔区 P-384 受限密钥（\(res.key.fingerprintSHA256)）· \(res.probeSummary)"
            } catch {
                self.managedKeys = MonitorDatabase.shared.listManagedKeys()
                self.statusMessage = "SE 受限密钥部署失败：\(error.localizedDescription)"
            }
            self.isBusy = false
        }
    }

    public func scanFingerprintForSelectedServer() {
        guard let idx = selectedIndex else { return }
        let server = servers[idx]
        let isolate = settings.isolateSSHConfig
        isBusy = true
        statusMessage = "正在解析并扫描 \(server.sshHost) 的主机公钥指纹..."
        Task { [weak self] in
            guard let self else { return }
            let ep = await SSHTelemetryClient.shared.resolveEndpoint(for: server, isolateSSHConfig: isolate)
            self.scanHostInput = ep.hostKeyLookupTarget
            self.scanPortInput = "\(ep.port)"
            do {
                let scanned = try await PrivateSSHAgent.shared.scanHostFingerprints(host: ep.hostname, port: ep.port)
                let remapped = scanned.map { fp in
                    TrustedHostFingerprint(
                        host: ep.hostKeyLookupTarget,
                        port: ep.port,
                        isHostKeyAlias: ep.isHostKeyAlias,
                        keyType: fp.keyType,
                        publicKey: fp.publicKey,
                        fingerprintSHA256: fp.fingerprintSHA256,
                        trustOrigin: .manualVerified
                    )
                }
                self.presentScannedFingerprints(remapped)
                self.activeTab = .vault
            } catch {
                self.scannedDiffs = []
                self.scannedTrustRevision = nil
                self.statusMessage = error.localizedDescription
            }
            self.isBusy = false
        }
    }

    // MARK: - Hardware Secure Enclave Vault Key Actions

    public func generateDedicatedECDSAP384Key() {
        let customName = keyImportName.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = customName.isEmpty ? "se-p384-\(managedKeys.count + 1)" : customName
        isBusy = true
        statusMessage = "正在安全隔区（Secure Enclave）芯片内生成专用 ECDSA P-384 硬件密钥「\(finalName)」..."

        Task { [weak self] in
            guard let self else { return }
            do {
                let saved: ManagedSSHKey = try await Task.detached(priority: .userInitiated) {
                    let generated = try PrivateSSHAgent.shared.generateDedicatedECDSAP384Key()
                    var payload = generated.storagePayload
                    defer { VaultCrypto.zeroMemory(&payload) }
                    return try MonitorDatabase.shared.storeEncryptedKey(
                        name: finalName,
                        keyType: generated.keyType,
                        publicKey: generated.publicKey,
                        fingerprintSHA256: generated.fingerprintSHA256,
                        pemData: payload,
                        isHardwareSE: true
                    )
                }.value
                self.managedKeys = MonitorDatabase.shared.listManagedKeys()
                self.keyImportName = ""
                let pubLine = "\n" + SSHKeyProvisioner.restrictedAuthorizedKeysLine(for: saved)
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(pubLine, forType: .string)
                self.statusMessage = "已生成安全隔区硬件密钥「\(saved.name)」（含前置换行分隔的内联受限 authorized_keys 条目已复制，\(saved.fingerprintSHA256)）"
            } catch {
                self.statusMessage = error.localizedDescription
            }
            self.isBusy = false
        }
    }

    public func copyPublicKey(_ key: ManagedSSHKey) {
        let cleanName = key.name.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == ".") }
        let label = cleanName.isEmpty ? "glassmonitor-se" : "glassmonitor-\(cleanName)"
        let pubLine = "\(key.keyType) \(key.publicKey) \(label)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(pubLine, forType: .string)
        statusMessage = "已复制「\(key.name)」的标准 OpenSSH 公钥到剪贴板"
    }

    public func copyRestrictedPublicKey(_ key: ManagedSSHKey) {
        let restrictedLine = "\n" + SSHKeyProvisioner.restrictedAuthorizedKeysLine(for: key)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(restrictedLine, forType: .string)
        statusMessage = "已复制「\(key.name)」的内联受限只读 authorized_keys 条目（含前置空行分隔，远端零 .sh 脚本落盘）"
    }

    public func deleteManagedKey(_ key: ManagedSSHKey) {
        clearSensitiveState()
        isBusy = true
        let activeAfterDelete = Set(
            servers.filter { $0.enabled && $0.managedKeyId != key.id }
                .compactMap(\.managedKeyId)
        )
        Task { [weak self] in
            guard let self else { return }
            do {
                try await Task.detached(priority: .userInitiated) {
                    try MonitorDatabase.shared.deleteManagedKey(id: key.id)
                    try PrivateSSHAgent.shared.syncActiveKeys(activeKeyIds: activeAfterDelete)
                }.value
                for i in self.servers.indices where self.servers[i].managedKeyId == key.id {
                    self.servers[i].managedKeyId = nil
                }
                self.managedKeys = MonitorDatabase.shared.listManagedKeys()
                self.onServersMutatedInPlace?(MonitorDatabase.shared.loadServers())
                self.statusMessage = "已从加密数据库与进程内 SSH Agent 中撤销硬件密钥引用「\(key.name)」"
            } catch {
                self.managedKeys = MonitorDatabase.shared.listManagedKeys()
                self.statusMessage = "撤销密钥失败：\(error.localizedDescription)"
            }
            self.isBusy = false
        }
    }

    public func revealManagedKeyWithBiometrics(_ key: ManagedSSHKey) {
        clearSensitiveState()
        let reqId = UUID()
        let ctx = LAContext()
        self.activeAuthRequestId = reqId
        self.activeAuthContext = ctx
        isBusy = true
        statusMessage = "请通过 Touch ID 或系统密码验证身份..."

        Task { [weak self] in
            guard let self else { return }
            do {
                try await BiometricGate.authenticate(context: ctx, reason: "验证身份以查看安全隔区硬件密钥「\(key.name)」信息")
                self.onBringWindowToFront?()
                guard self.activeAuthRequestId == reqId,
                      self.isWindowVisible,
                      self.activeTab == .vault,
                      !VaultCrypto.shared.isVaultLocked else {
                    self.clearSensitiveState()
                    self.isBusy = false
                    return
                }
                var payload = try MonitorDatabase.shared.loadDecryptedKeyPEM(id: key.id)
                let toidBytes = HardwareSEP384.parseTokenOID(from: payload)?.count ?? 0
                VaultCrypto.zeroMemory(&payload)

                let text = """
                [Apple Silicon 安全隔区（Secure Enclave）硬件绑定密钥 · 物理不可导出]
                密钥名称：\(key.name)
                算法规格：\(key.keyType)（384-bit 硬件椭圆曲线 · unlockedDevice · TokenOID \(toidBytes) B）
                公钥指纹：\(key.fingerprintSHA256)
                受限公钥：\(SSHKeyProvisioner.restrictedAuthorizedKeysLine(for: key))
                安全说明：私钥在安全隔区芯片内生成并永久驻留，数据库中仅经 AES-256-GCM 封存硬件 Token 引用（ctkd ObjectID），任何应用（包括本程序自身）均无法读取或导出明文私钥。
                """

                self.revealedKeyName = key.name
                self.revealedPEMPreview = text
                self.statusMessage = "已显示安全隔区硬件密钥信息（20 秒后或关闭/失焦窗口时自动隐藏）"
                self.isBusy = false
                self.onBringWindowToFront?()

                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                    Task { @MainActor [weak self] in
                        guard let self, self.activeAuthRequestId == reqId else { return }
                        self.activeAuthContext = nil
                        self.activeAuthRequestId = nil
                    }
                }

                let hideWork = DispatchWorkItem { [weak self] in
                    Task { @MainActor [weak self] in
                        self?.clearSensitiveState()
                        self?.statusMessage = "密钥详情已自动隐藏"
                    }
                }
                self.previewAutoHideWork = hideWork
                DispatchQueue.main.asyncAfter(deadline: .now() + 20, execute: hideWork)
            } catch {
                self.onBringWindowToFront?()
                self.clearSensitiveState()
                self.isBusy = false
                self.statusMessage = error.localizedDescription
            }
        }
    }

    // MARK: - Fingerprint Actions

    public func scanManualHostFingerprint() {
        let host = scanHostInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = Int(scanPortInput.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 22
        guard SSHInputValidator.isSafeHostOrAlias(host), (1...65535).contains(port) else {
            statusMessage = "请输入有效的主机名/IP 与端口（1–65535）"
            return
        }
        isBusy = true
        statusMessage = "正在扫描 \(host):\(port) 的主机公钥指纹..."
        Task { [weak self] in
            guard let self else { return }
            do {
                let scanned = try await PrivateSSHAgent.shared.scanHostFingerprints(host: host, port: port)
                self.presentScannedFingerprints(scanned)
            } catch {
                self.scannedDiffs = []
                self.scannedTrustRevision = nil
                self.statusMessage = error.localizedDescription
            }
            self.isBusy = false
        }
    }

    private func presentScannedFingerprints(_ scanned: [TrustedHostFingerprint]) {
        let existingList: [TrustedHostFingerprint]
        do {
            existingList = try MonitorDatabase.shared.listVerifiedHostFingerprints()
        } catch {
            self.scannedDiffs = []
            self.scannedTrustRevision = nil
            self.statusMessage = "❌ 无法核验现有指纹库（已中止扫描对比）：\(error.localizedDescription)"
            return
        }

        self.scannedTrustRevision = MonitorDatabase.shared.currentTrustRevision()
        let diffs: [ScannedFingerprintDiff] = scanned.map { cand in
            let existing = existingList.first {
                $0.host == cand.host && $0.port == cand.port && $0.isHostKeyAlias == cand.isHostKeyAlias && $0.keyType == cand.keyType
            }
            return ScannedFingerprintDiff(candidate: cand, existingMatch: existing)
        }

        if diffs.contains(where: \.isKeyChanged) {
            self.scannedDiffs = diffs
            self.statusMessage = "⚠️ 警告：检测到已有主机公钥指纹发生变化！请确认是否为服务器重装/密钥轮换，警惕 MITM 攻击！"
        } else if !diffs.isEmpty && diffs.allSatisfy({ $0.existingMatch?.trustOrigin == .manualVerified && !$0.isKeyChanged }) {
            let fpText = diffs.first?.candidate.fingerprintSHA256 ?? ""
            self.scannedDiffs = []
            self.scannedTrustRevision = nil
            self.statusMessage = "✅ 指纹已存在：该主机全部 \(diffs.count) 条公钥指纹已人工核对并信任（\(fpText)），无需重复添加"
        } else if !diffs.isEmpty && diffs.allSatisfy({ $0.existingMatch != nil && !$0.isKeyChanged }) {
            self.scannedDiffs = diffs
            self.statusMessage = "该指纹此前通过 TOFU 记录，可核对 SHA256 后点击信任入库升级为人工核对"
        } else {
            self.scannedDiffs = diffs
            self.statusMessage = "扫描到 \(diffs.count) 条主机公钥指纹（Ed25519 / ECDSA / RSA），请核对 SHA256 后点击信任入库"
        }
    }

    public func trustScannedFingerprints(confirmOverwriteChanged: Bool) {
        guard !scannedDiffs.isEmpty else { return }

        let expected = expectedFingerprintInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetDiffs: [ScannedFingerprintDiff]
        if !expected.isEmpty {
            targetDiffs = scannedDiffs.filter { $0.candidate.fingerprintSHA256 == expected }
            guard !targetDiffs.isEmpty else {
                statusMessage = "❌ 扫描结果与你输入的预期指纹不匹配，已拒绝入库！"
                return
            }
        } else {
            targetDiffs = scannedDiffs
        }

        if targetDiffs.contains(where: \.isKeyChanged) && !confirmOverwriteChanged {
            statusMessage = "检测到密钥变更，请点击「确认轮换并覆盖旧指纹」按钮"
            return
        }

        let toInsert = targetDiffs.map(\.candidate)
        let expectedRev = scannedTrustRevision
        isBusy = true
        Task { [weak self] in
            guard let self else { return }
            do {
                let updatedList: [TrustedHostFingerprint] = try await Task.detached(priority: .userInitiated) {
                    try MonitorDatabase.shared.upsertHostFingerprintsBatch(toInsert, expectedTrustRevision: expectedRev)
                    _ = try MonitorDatabase.shared.writeControlledKnownHostsFile()
                    return try MonitorDatabase.shared.listVerifiedHostFingerprints()
                }.value
                self.fingerprints = updatedList
                self.scannedDiffs = []
                self.scannedTrustRevision = nil
                self.expectedFingerprintInput = ""
                self.statusMessage = "已原子写入 \(toInsert.count) 条受 HMAC 保护的主机指纹"
            } catch {
                self.statusMessage = "指纹入库失败：\(error.localizedDescription)"
            }
            self.isBusy = false
        }
    }

    public func deleteFingerprint(_ fp: TrustedHostFingerprint) {
        isBusy = true
        Task { [weak self] in
            guard let self else { return }
            do {
                let updatedList: [TrustedHostFingerprint] = try await Task.detached(priority: .userInitiated) {
                    try MonitorDatabase.shared.deleteHostFingerprint(id: fp.id)
                    _ = try MonitorDatabase.shared.writeControlledKnownHostsFile()
                    return try MonitorDatabase.shared.listVerifiedHostFingerprints()
                }.value
                self.fingerprints = updatedList
                self.statusMessage = "已撤销主机指纹：\(fp.knownHostsTarget) (\(fp.keyType))"
            } catch {
                self.statusMessage = "撤销指纹失败：\(error.localizedDescription)"
            }
            self.isBusy = false
        }
    }

    // MARK: - Global & Atomic Save

    public func resetTraffic(serverId: String? = nil) {
        do {
            try MonitorDatabase.shared.resetTraffic(serverId: serverId)
            onTrafficReset?()
            statusMessage = serverId == nil ? "已清空所有主机的流量采样记录" : "已清空当前主机的流量采样记录"
        } catch {
            statusMessage = "清空流量记录失败：\(error.localizedDescription)"
        }
    }

    private nonisolated static func sanitizeServerForPersistence(_ srv: ServerConfig, sortOrder: Int) -> ServerConfig? {
        let host = srv.sshHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SSHInputValidator.isSafeHostOrAlias(host) else { return nil }
        let user = srv.username?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        if let u = user, !SSHInputValidator.isSafeUsername(u) { return nil }
        let iface = srv.networkInterface?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        if let i = iface, !SSHInputValidator.isSafeInterfaceName(i) { return nil }
        let resolvedHost = srv.resolvedHostname?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        if let rh = resolvedHost, !SSHInputValidator.isSafeHostOrAlias(rh) { return nil }
        let hka = srv.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        if let alias = hka, !SSHInputValidator.isSafeHostOrAlias(alias) { return nil }

        var s = srv
        s.sortOrder = sortOrder
        s.sshHost = host
        s.resolvedHostname = resolvedHost ?? host
        s.hostKeyAlias = hka
        s.name = String(s.name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(10))
        if s.name.isEmpty { s.name = String(host.prefix(10)) }
        s.username = user
        s.identityFile = nil
        s.networkInterface = iface
        s.billingResetDay = min(max(s.billingResetDay, 1), 28)
        return s
    }

    public func revealDatabaseInFinder() {
        NSWorkspace.shared.activateFileViewerSelecting([MonitorDatabase.shared.databaseURL])
    }

    public func saveAndApply() {
        var cleaned: [ServerConfig] = []
        for (idx, srv) in servers.enumerated() {
            let host = srv.sshHost.trimmingCharacters(in: .whitespacesAndNewlines)
            guard SSHInputValidator.isSafeHostOrAlias(host) else {
                statusMessage = "保存被拒绝：第 \(idx + 1) 台主机「\(srv.name)」的 SSH 主机格式不合法或为空"
                return
            }
            let user = srv.username?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            if let u = user, !SSHInputValidator.isSafeUsername(u) {
                statusMessage = "保存被拒绝：主机「\(srv.name)」的用户名包含非法字符"
                return
            }
            let iface = srv.networkInterface?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            if let i = iface, !SSHInputValidator.isSafeInterfaceName(i) {
                statusMessage = "保存被拒绝：主机「\(srv.name)」的网卡名不合法"
                return
            }
            let resolvedHost = srv.resolvedHostname?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            if let rh = resolvedHost, !SSHInputValidator.isSafeHostOrAlias(rh) {
                statusMessage = "保存被拒绝：主机「\(srv.name)」的实际连接地址 HostName 不合法"
                return
            }
            let hka = srv.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            if let alias = hka, !SSHInputValidator.isSafeHostOrAlias(alias) {
                statusMessage = "保存被拒绝：主机「\(srv.name)」的 HostKeyAlias 不合法"
                return
            }
            var s = srv
            s.sortOrder = idx
            s.sshHost = host
            s.resolvedHostname = resolvedHost ?? host
            s.hostKeyAlias = hka
            s.name = String(s.name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(10))
            if s.name.isEmpty { s.name = String(host.prefix(10)) }
            s.username = user
            s.identityFile = nil
            s.networkInterface = iface
            s.billingResetDay = min(max(s.billingResetDay, 1), 28)
            cleaned.append(s)
        }

        let snapshotSettings = settings
        isBusy = true
        Task { [weak self] in
            guard let self else { return }
            do {
                try await Task.detached(priority: .userInitiated) {
                    try MonitorDatabase.shared.saveSettingsAndServers(settings: snapshotSettings, servers: cleaned)
                    SSHTelemetryClient.shared.invalidateEndpointCache()
                }.value
                self.servers = cleaned
                self.onApply(cleaned, snapshotSettings)
                self.statusMessage = "已原子提交到 SQLite 数据库并重建安全连接"
            } catch {
                self.statusMessage = "保存失败（已回滚）：\(error.localizedDescription)"
            }
            self.isBusy = false
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

// MARK: - Settings Root View

public struct SettingsRootView: View {
    @ObservedObject var editor: SettingsEditorViewModel

    public init(editor: SettingsEditorViewModel) {
        self.editor = editor
    }

    public var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Picker("", selection: $editor.activeTab) {
                    ForEach(SettingsTab.allCases, id: \.rawValue) { tab in
                        Text(tab.title).tag(tab)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .fixedSize()

                Spacer(minLength: 12)

                HStack(spacing: 6) {
                    Text("刷新周期")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                    Picker("", selection: $editor.settings.refreshInterval) {
                        ForEach(RefreshInterval.allCases) { iv in
                            Text(iv.displayName).tag(iv)
                        }
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                .fixedSize()

                HStack(spacing: 6) {
                    Text("流量计费")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                    Picker("", selection: $editor.settings.trafficMode) {
                        ForEach(TrafficMode.allCases) { m in
                            Text(m.displayName).tag(m)
                        }
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                .fixedSize()

                Button("定位数据库") { editor.revealDatabaseInFinder() }
                    .controlSize(.small)
                    .fixedSize()
            }
            .padding(.horizontal, 16)
            .frame(height: 46)
            .background(Color.primary.opacity(0.03))

            Divider()

            Group {
                switch editor.activeTab {
                case .hosts: hostsTabView
                case .vault: vaultTabView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            HStack(spacing: 10) {
                Toggle("严格指纹", isOn: $editor.settings.strictHostKeyChecking)
                    .font(.system(size: 11.5))
                    .fixedSize(horizontal: true, vertical: false)
                Label("独立 ssh_config · 短连接零驻留", systemImage: "lock.shield")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .help(Text(verbatim: "运行时始终使用数据库生成的私有 ssh_config（不读取 ~/.ssh/config），禁用 SSH ControlMaster 持久化复用，后台零 ssh [mux] 进程驻留"))

                Spacer(minLength: 8)

                if let msg = editor.statusMessage {
                    Text(verbatim: msg)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                        .help(Text(verbatim: msg))
                }

                Button("保存并立即刷新") { editor.saveAndApply() }
                    .keyboardShortcut("s", modifiers: .command)
                    .buttonStyle(.borderedProminent)
                    .fixedSize(horizontal: true, vertical: false)
            }
            .padding(.horizontal, 16)
            .frame(height: 44)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .sheet(item: $editor.importSheetVM) { sheetVM in
            OnboardingImportView(vm: sheetVM)
                .frame(width: 600, height: 560)
        }
    }

    // MARK: - Tab 1: Hosts

    private var hostsTabView: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                List(selection: $editor.selectedServerId) {
                    ForEach(editor.servers) { srv in
                        HStack(spacing: 7) {
                            Circle()
                                .fill(srv.enabled ? Color.green : Color.secondary.opacity(0.4))
                                .frame(width: 7, height: 7)
                            VStack(alignment: .leading, spacing: 1) {
                                HStack(spacing: 4) {
                                    Text(verbatim: srv.name.isEmpty ? "(未命名)" : srv.name)
                                        .font(.system(size: 12.5, weight: .medium))
                                        .lineLimit(1)
                                    if editor.managedKey(for: srv)?.isHardwareSE == true {
                                        Text("SE")
                                            .font(.system(size: 8.5, weight: .bold, design: .rounded))
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 4)
                                            .padding(.vertical, 0.5)
                                            .background(Capsule().fill(Color.green.opacity(0.15)))
                                    }
                                }
                                Text(verbatim: srv.sshHost.isEmpty ? "待填主机" : srv.sshHost)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        .padding(.vertical, 2)
                        .tag(srv.id)
                    }
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)

                Divider()

                VStack(spacing: 6) {
                    HStack(spacing: 6) {
                        Button { editor.addNewServer() } label: {
                            Image(systemName: "plus")
                                .font(.system(size: 11, weight: .semibold))
                                .frame(width: 14, height: 14)
                        }
                        Button { editor.deleteSelectedServer() } label: {
                            Image(systemName: "minus")
                                .font(.system(size: 11, weight: .semibold))
                                .frame(width: 14, height: 14)
                        }
                        .disabled(editor.selectedIndex == nil)
                        Spacer()
                        Button { editor.moveSelectedServer(offset: -1) } label: {
                            Image(systemName: "chevron.up")
                                .font(.system(size: 11, weight: .semibold))
                                .frame(width: 14, height: 14)
                        }
                        .disabled((editor.selectedIndex ?? 0) <= 0)
                        Button { editor.moveSelectedServer(offset: 1) } label: {
                            Image(systemName: "chevron.down")
                                .font(.system(size: 11, weight: .semibold))
                                .frame(width: 14, height: 14)
                        }
                        .disabled(editor.selectedIndex == nil || (editor.selectedIndex ?? 0) >= editor.servers.count - 1)
                    }

                    Button { editor.importFromSSHConfig() } label: {
                        Text(verbatim: "从 ~/.ssh/config 导入主机...")
                            .lineLimit(1)
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(editor.isBusy)
                    .controlSize(.small)
                }
                .padding(8)
                .fixedSize(horizontal: false, vertical: true)
            }
            .frame(minWidth: 215, idealWidth: 215, maxWidth: 215)

            Divider()

            hostDetailPane
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private var hostDetailPane: some View {
        if let idx = editor.selectedIndex {
            let hasSEKey = editor.managedKey(for: editor.servers[idx])?.isHardwareSE == true
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 8) {
                        Text("主机连接配置")
                            .font(.system(size: 13.5, weight: .semibold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        if hasSEKey {
                            Label("SE 硬件受限密钥", systemImage: "cpu.fill")
                                .font(.system(size: 10.5, weight: .semibold))
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .foregroundStyle(.green)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.green.opacity(0.14)))
                        } else {
                            Label("待部署 SE 密钥", systemImage: "exclamationmark.shield")
                                .font(.system(size: 10.5, weight: .medium))
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.orange.opacity(0.14)))
                        }
                        Spacer(minLength: 6)
                        Button(hasSEKey ? "轮换 SE 受限密钥" : "部署 SE 受限密钥") {
                            editor.provisionSESelectedServer()
                        }
                        .disabled(editor.isBusy || !HardwareSEP384.isAvailable)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                        .help(Text(verbatim: "在 Apple Silicon 安全隔区生成独立 P-384 硬件密钥，无需在远端创建任何 .sh 脚本，仅向 ~/.ssh/authorized_keys 已有公钥下方空一行追加内联 command=\"/bin/sh -c 'head ...'\",restrict 只读监控公钥（绝不删除原有日常登录公钥）"))

                        Button("扫描主机指纹") { editor.scanFingerprintForSelectedServer() }
                            .disabled(editor.isBusy)
                            .controlSize(.small)
                            .fixedSize(horizontal: true, vertical: false)

                        Button(editor.isBusy ? "处理中..." : "测试 SSH 连接") { editor.testSelectedServer() }
                            .disabled(editor.isBusy)
                            .controlSize(.small)
                            .fixedSize(horizontal: true, vertical: false)
                    }

                    formRow("显示名称（最多 10 个字符）") {
                        TextField("例如：Tokyo-Node", text: limitedNameBinding(idx: idx, maxLength: 10))
                            .textFieldStyle(.roundedBorder)
                    }

                    HStack(spacing: 12) {
                        formRow("SSH 主机标识 / 别名") {
                            TextField("别名、域名或 IP", text: $editor.servers[idx].sshHost)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }

                        formRow("实际连接地址 HostName（存入独立 ssh_config）") {
                            TextField("留空默认同左（域名或 IP）", text: optionalStringBinding(idx: idx, keyPath: \.resolvedHostname))
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }
                    }

                    HStack(spacing: 12) {
                        formRow("SSH 端口（可选）") {
                            TextField("默认跟随 ssh config / 22", text: optionalIntBinding(idx: idx, keyPath: \.port))
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }

                        formRow("用户名（可选）") {
                            TextField("留空跟随 ssh config", text: optionalStringBinding(idx: idx, keyPath: \.username))
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }
                    }

                    formRow("绑定的安全隔区硬件密钥") {
                        Picker("", selection: managedKeyBinding(idx: idx)) {
                            Text("未绑定（点击右上角「部署 SE 受限密钥」自动生成部署）").tag("")
                            ForEach(editor.managedKeys) { key in
                                Text(verbatim: "🛡️ SE 硬件芯片：\(key.name) (\(key.keyType))").tag(key.id)
                            }
                        }
                        .labelsHidden()
                    }

                    Divider()

                    Text("监控、月度重置与配额")
                        .font(.system(size: 13.5, weight: .semibold))

                    HStack(spacing: 12) {
                        formRow("指定网卡（可选）") {
                            TextField("留空自动排除虚拟网卡", text: optionalStringBinding(idx: idx, keyPath: \.networkInterface))
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }

                        formRow("TCP 测速端口（可选）") {
                            TextField("留空跟随 SSH 端口", text: optionalIntBinding(idx: idx, keyPath: \.probePort))
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }
                    }

                    HStack(spacing: 12) {
                        formRow("月流量重置日（每月 1–28 日）") {
                            Picker("", selection: $editor.servers[idx].billingResetDay) {
                                ForEach(1...28, id: \.self) { day in
                                    Text("每月 \(day) 日").tag(day)
                                }
                            }
                            .labelsHidden()
                        }

                        formRow("月度流量配额 GB（可选）") {
                            TextField("例如：200（勾选下方开关在底栏显示）", text: optionalDoubleBinding(idx: idx, keyPath: \.monthlyQuotaGB))
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Toggle("启用该主机监控", isOn: $editor.servers[idx].enabled)
                        Toggle("在底栏显示该主机流量配额（可多选，需填写上方配额 GB）", isOn: $editor.servers[idx].showQuotaRing)
                        Toggle("在延迟栏显示 CPU 温度（适合物理机 / NAS）", isOn: $editor.servers[idx].showTemperature)
                        Toggle("优先在中号（2×2）卡片中展示", isOn: $editor.servers[idx].isCore)
                    }
                    .font(.system(size: 12.5))

                    HStack {
                        Button("清空当前主机流量记录") { editor.resetTraffic(serverId: editor.servers[idx].id) }
                            .controlSize(.small)
                        Spacer()
                    }
                    .padding(.top, 4)
                }
                .padding(18)
            }
        } else {
            VStack(spacing: 12) {
                Image(systemName: "server.rack")
                    .font(.system(size: 32))
                    .foregroundStyle(.secondary)
                Text("尚未添加监控主机")
                    .font(.system(size: 14, weight: .semibold))
                Text(verbatim: "点击左下角「+」手动添加，或从 ~/.ssh/config 一键导入主机并由安全隔区芯片自动生成部署受限监控密钥。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                HStack(spacing: 10) {
                    Button { editor.importFromSSHConfig() } label: {
                        Text(verbatim: "从 ~/.ssh/config 导入并生成 SE 密钥")
                    }
                    .disabled(editor.isBusy)
                    .buttonStyle(.borderedProminent)
                    Button("手动添加主机") { editor.addNewServer() }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: - Tab 2: Secure Enclave Hardware Keys & Fingerprints Vault

    private var vaultTabView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Text(verbatim: "安全隔区硬件密钥库（\(VaultCrypto.shared.currentBackendMode.rawValue)）")
                            .font(.system(size: 13, weight: .semibold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        Spacer()
                        TextField("可选密钥别名（如 prod-se）", text: $editor.keyImportName)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 170)
                        Button("手动生成 SE 硬件 P-384") { editor.generateDedicatedECDSAP384Key() }
                            .disabled(editor.isBusy || !HardwareSEP384.isAvailable)
                            .controlSize(.small)
                            .fixedSize(horizontal: true, vertical: false)
                    }

                    Text(verbatim: "安全架构：主密钥与每把监控密钥均在 Apple Silicon 安全隔区芯片内生成并永久驻留（物理不可导出），签名通过进程内 LOCAL_PEERPID + 父进程链强校验 Agent 完成（零外部 ssh-agent 子进程，仅允许本应用直接拉起的 /usr/bin/ssh 请求签名）。\n注意：安全隔区版不在服务器上落盘任何 .sh 脚本文件，但需要在目标服务器的 ~/.ssh/authorized_keys 已有公钥下方空一行追加一条内联 command=\"/bin/sh -c 'head ...'\",restrict 的只读监控公钥（绝不删除远端原有的日常登录公钥）。若无法接受向远端 authorized_keys 添加内容，请使用仓库 classic 普通版分支。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    if editor.managedKeys.isEmpty {
                        Text("暂未生成安全隔区硬件密钥。可在主机页点击「部署 SE 受限密钥」自动生成部署，或点击右上角手动生成。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(editor.managedKeys) { key in
                            HStack(spacing: 8) {
                                Image(systemName: "cpu.fill")
                                    .foregroundStyle(.green)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(verbatim: "\(key.name)  (\(key.keyType))")
                                            .font(.system(size: 12, weight: .medium))
                                        Text("SE 硬件芯片 · 私钥不可导出")
                                            .font(.system(size: 9.5, weight: .semibold))
                                            .lineLimit(1)
                                            .fixedSize(horizontal: true, vertical: false)
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Capsule().fill(Color.green.opacity(0.14)))
                                    }
                                    Text(verbatim: key.fingerprintSHA256)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("复制受限公钥") { editor.copyRestrictedPublicKey(key) }
                                    .disabled(editor.isBusy)
                                    .controlSize(.small)
                                Button("复制公钥") { editor.copyPublicKey(key) }
                                    .disabled(editor.isBusy)
                                    .controlSize(.small)
                                Button("Touch ID 查看") { editor.revealManagedKeyWithBiometrics(key) }
                                    .disabled(editor.isBusy)
                                    .controlSize(.small)
                                Button("撤销并删除") { editor.deleteManagedKey(key) }
                                    .disabled(editor.isBusy)
                                    .controlSize(.small)
                            }
                            .padding(8)
                            .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
                        }
                    }

                    if let preview = editor.revealedPEMPreview {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(verbatim: "安全隔区硬件密钥详情：\(editor.revealedKeyName ?? "")（20 秒或失焦/关闭自动隐藏）")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(.green)
                                Spacer()
                                Button("立即隐藏") { editor.clearSensitiveState() }
                                    .controlSize(.mini)
                            }
                            ScrollView {
                                Text(verbatim: preview)
                                    .font(.system(size: 10, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .frame(height: 92)
                        }
                        .padding(8)
                        .background(RoundedRectangle(cornerRadius: 8).stroke(Color.green.opacity(0.6)))
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    Text("受信任主机指纹库（SQLite + HKDF-HMAC 防篡改校验）")
                        .font(.system(size: 13, weight: .semibold))

                    HStack(spacing: 8) {
                        TextField("主机名或 IP", text: $editor.scanHostInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                        TextField("端口", text: $editor.scanPortInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                            .frame(width: 72)
                        Button("扫描主机指纹") { editor.scanManualHostFingerprint() }
                            .disabled(editor.isBusy)
                            .controlSize(.small)
                    }

                    if !editor.scannedDiffs.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(editor.hasKeyChangeWarning
                                     ? "⚠️ 检测到主机密钥变更（谨防中间人攻击）"
                                     : "待核验的新指纹（请通过服务器控制台核对 SHA256）：")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(editor.hasKeyChangeWarning ? .red : .cyan)
                                Spacer()
                                if editor.hasKeyChangeWarning {
                                    Button("确认轮换并覆盖旧指纹") {
                                        editor.trustScannedFingerprints(confirmOverwriteChanged: true)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.red)
                                    .controlSize(.small)
                                } else {
                                    Button("信任并入库") {
                                        editor.trustScannedFingerprints(confirmOverwriteChanged: false)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                }
                                Button("取消") { editor.scannedDiffs = [] }
                                    .controlSize(.small)
                            }

                            TextField("可选：粘贴来自独立渠道的预期 SHA256:... 指纹强制比对", text: $editor.expectedFingerprintInput)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(size: 11, design: .monospaced))

                            ForEach(editor.scannedDiffs) { diff in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: "\(diff.candidate.knownHostsTarget)  [\(diff.candidate.keyType)]  新: \(diff.candidate.fingerprintSHA256)")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(diff.isKeyChanged ? .red : .primary)
                                        .textSelection(.enabled)
                                    if let old = diff.existingMatch, diff.isKeyChanged {
                                        Text(verbatim: "    旧已信任指纹: \(old.fingerprintSHA256)")
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(.orange)
                                    }
                                }
                            }
                        }
                        .padding(10)
                        .background(RoundedRectangle(cornerRadius: 8).fill((editor.hasKeyChangeWarning ? Color.red : Color.cyan).opacity(0.10)))
                    }

                    if editor.fingerprints.isEmpty {
                        Text("指纹库为空。开启「严格指纹」时，需先扫描并信任目标主机指纹。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(editor.fingerprints) { fp in
                            HStack(spacing: 8) {
                                Image(systemName: fp.trustOrigin == .manualVerified ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                                    .foregroundStyle(fp.trustOrigin == .manualVerified ? .green : .orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: "\(fp.knownHostsTarget)  (\(fp.keyType))  [\(fp.trustOrigin == .manualVerified ? "人工核验" : "TOFU 自动记录")]")
                                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                                    Text(verbatim: fp.fingerprintSHA256)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("撤销") { editor.deleteFingerprint(fp) }
                                    .controlSize(.small)
                            }
                            .padding(8)
                            .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
                        }
                    }
                }
            }
            .padding(18)
        }
    }

    // MARK: - Form Binding Helpers

    private func formRow<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(.secondary)
            content()
        }
    }

    private func managedKeyBinding(idx: Int) -> Binding<String> {
        Binding(
            get: {
                guard idx < editor.servers.count else { return "" }
                return editor.servers[idx].managedKeyId ?? ""
            },
            set: { val in
                guard idx < editor.servers.count else { return }
                editor.servers[idx].managedKeyId = val.isEmpty ? nil : val
            }
        )
    }

    private func limitedNameBinding(idx: Int, maxLength: Int) -> Binding<String> {
        Binding(
            get: {
                guard idx < editor.servers.count else { return "" }
                return editor.servers[idx].name
            },
            set: { newValue in
                guard idx < editor.servers.count else { return }
                editor.servers[idx].name = String(newValue.prefix(maxLength))
            }
        )
    }

    private func optionalStringBinding(idx: Int, keyPath: WritableKeyPath<ServerConfig, String?>) -> Binding<String> {
        Binding(
            get: {
                guard idx < editor.servers.count else { return "" }
                return editor.servers[idx][keyPath: keyPath] ?? ""
            },
            set: { newValue in
                guard idx < editor.servers.count else { return }
                let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                editor.servers[idx][keyPath: keyPath] = trimmed.isEmpty ? nil : newValue
            }
        )
    }

    private func optionalIntBinding(idx: Int, keyPath: WritableKeyPath<ServerConfig, Int?>) -> Binding<String> {
        Binding(
            get: {
                guard idx < editor.servers.count,
                      let val = editor.servers[idx][keyPath: keyPath] else { return "" }
                return "\(val)"
            },
            set: { newValue in
                guard idx < editor.servers.count else { return }
                let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    editor.servers[idx][keyPath: keyPath] = nil
                } else if let parsed = Int(trimmed), (1...65535).contains(parsed) {
                    editor.servers[idx][keyPath: keyPath] = parsed
                }
            }
        )
    }

    private func optionalDoubleBinding(idx: Int, keyPath: WritableKeyPath<ServerConfig, Double?>) -> Binding<String> {
        Binding(
            get: {
                guard idx < editor.servers.count,
                      let val = editor.servers[idx][keyPath: keyPath], val > 0 else { return "" }
                return val.truncatingRemainder(dividingBy: 1) == 0 ? String(format: "%.0f", val) : String(format: "%.1f", val)
            },
            set: { newValue in
                guard idx < editor.servers.count else { return }
                let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    editor.servers[idx][keyPath: keyPath] = nil
                } else if let parsed = Double(trimmed), parsed.isFinite, parsed >= 0 {
                    editor.servers[idx][keyPath: keyPath] = parsed > 0 ? parsed : nil
                }
            }
        )
    }
}

// MARK: - Interactive First-Launch & `~/.ssh/config` Import Onboarding (Pure Secure Enclave Auto-Provisioning)

public struct OnboardingHostItem: Identifiable, Sendable {
    public var id: String { server.id }
    public let server: ServerConfig
    public let detectedKeyName: String?
    public let detectedFingerprints: [TrustedHostFingerprint]
    public var detectedFingerprint: TrustedHostFingerprint? { detectedFingerprints.first }
    public let alreadyExists: Bool
    public var selected: Bool
}

@MainActor
public final class OnboardingImportViewModel: ObservableObject, Identifiable {
    public let id = UUID()
    @Published public var items: [OnboardingHostItem]
    @Published public var importKnownHostsFingerprints: Bool = true
    @Published public var openVaultAfterImport: Bool
    @Published public var isBusy: Bool = false
    @Published public var statusText: String?

    public let isFirstLaunch: Bool
    private let onConfirm: ([OnboardingHostItem], Bool, Bool) -> Void
    private let onCancel: () -> Void

    public init(
        candidates: [DiscoveredSSHHostCandidate],
        existingHostKeys: Set<String> = [],
        isFirstLaunch: Bool,
        onConfirm: @escaping ([OnboardingHostItem], Bool, Bool) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.isFirstLaunch = isFirstLaunch
        self.onConfirm = onConfirm
        self.onCancel = onCancel
        let gitHostingDomains: Set<String> = [
            "github.com", "ssh.github.com", "gitlab.com", "bitbucket.org", "gitee.com", "codeberg.org"
        ]
        let mapped: [OnboardingHostItem] = candidates.map { c in
            let aliasLower = c.server.sshHost.lowercased()
            let hostLower = c.server.effectiveHostname.lowercased()
            let exists = existingHostKeys.contains(aliasLower)
            let isGitHost = gitHostingDomains.contains(aliasLower) || gitHostingDomains.contains(hostLower)
            return OnboardingHostItem(
                server: c.server,
                detectedKeyName: c.detectedKeyName,
                detectedFingerprints: c.detectedFingerprints,
                alreadyExists: exists,
                selected: !exists && !isGitHost
            )
        }
        self.items = mapped
        let anyMissingFP = mapped.contains { $0.selected && $0.detectedFingerprint == nil }
        self.openVaultAfterImport = isFirstLaunch && anyMissingFP
    }

    public var selectedCount: Int {
        items.filter { $0.selected && !$0.alreadyExists }.count
    }

    public func selectAll() {
        for idx in items.indices where !items[idx].alreadyExists {
            items[idx].selected = true
        }
    }

    public func deselectAll() {
        for idx in items.indices {
            items[idx].selected = false
        }
    }

    public func confirmSelection() {
        let picked = items.filter { $0.selected && !$0.alreadyExists }
        guard !picked.isEmpty else { return }
        isBusy = true
        onConfirm(picked, importKnownHostsFingerprints, openVaultAfterImport)
    }

    public func cancel() {
        onCancel()
    }
}

public struct OnboardingImportView: View {
    @ObservedObject var vm: OnboardingImportViewModel

    public init(vm: OnboardingImportViewModel) {
        self.vm = vm
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 28, height: 28)
                    Text(verbatim: vm.isFirstLaunch ? "欢迎使用 Glass Monitor（安全隔区版）· 选择要监控的服务器" : "从 ~/.ssh/config 选择要导入的服务器")
                        .font(.system(size: 15, weight: .semibold))
                }
                Text(verbatim: "已从 ~/.ssh/config 与 ~/.ssh/known_hosts 扫描到以下 \(vm.items.count) 台主机。确认后不会复制本机 ~/.ssh 原有私钥，而是由 Apple Silicon 安全隔区芯片自动为每台主机生成独立的 P-384 硬件密钥，并通过既有 SSH 登录上传受限只读公钥。")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(16)

            Divider()

            HStack(spacing: 10) {
                Text("已勾选 \(vm.selectedCount) / \(vm.items.count) 台主机")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(.secondary)
                Spacer()
                Button("全选") { vm.selectAll() }
                    .controlSize(.small)
                    .disabled(vm.isBusy)
                Button("全不选") { vm.deselectAll() }
                    .controlSize(.small)
                    .disabled(vm.isBusy)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.primary.opacity(0.03))

            Divider()

            ScrollView {
                VStack(spacing: 6) {
                    ForEach(vm.items.indices, id: \.self) { idx in
                        let item = vm.items[idx]
                        HStack(spacing: 10) {
                            Toggle("", isOn: $vm.items[idx].selected)
                                .labelsHidden()
                                .disabled(item.alreadyExists || vm.isBusy)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(verbatim: item.server.name)
                                        .font(.system(size: 12.5, weight: .semibold))
                                    if item.alreadyExists {
                                        Text("已存在")
                                            .font(.system(size: 9.5, weight: .medium))
                                            .foregroundStyle(.secondary)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Capsule().fill(Color.primary.opacity(0.08)))
                                    }
                                }
                                let userPrefix = item.server.username.map { "\($0)@" } ?? ""
                                let portSuffix = ":\(item.server.port ?? 22)"
                                Text(verbatim: "\(userPrefix)\(item.server.effectiveHostname)\(portSuffix)")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }

                            Spacer()

                            HStack(spacing: 6) {
                                if let fp = item.detectedFingerprint {
                                    HStack(spacing: 3) {
                                        Image(systemName: "checkmark.shield.fill")
                                            .font(.system(size: 10))
                                            .foregroundStyle(.green)
                                        Text(verbatim: SSHInputValidator.shortHostKeyBadge(for: fp.keyType))
                                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.green.opacity(0.11)))
                                }

                                HStack(spacing: 4) {
                                    Image(systemName: "cpu.fill")
                                        .font(.system(size: 10))
                                        .foregroundStyle(.green)
                                    Text(verbatim: item.detectedKeyName.map { "经 \($0) 部署 SE" } ?? "经 SSH Agent 部署 SE")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(RoundedRectangle(cornerRadius: 6).fill(Color.green.opacity(0.10)))
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(
                            RoundedRectangle(cornerRadius: 8)
                                .fill(item.selected && !item.alreadyExists ? Color.accentColor.opacity(0.08) : Color.primary.opacity(0.03))
                        )
                        .opacity(item.alreadyExists ? 0.55 : 1.0)
                    }
                }
                .padding(14)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                Text(verbatim: "⚠️ 重要提示：安全隔区版虽然安全隔离到位且不在服务器创建任何 .sh 脚本文件，但需要在所选服务器的 ~/.ssh/authorized_keys 已有公钥下方空一行追加一条内联 command=\"/bin/sh -c 'head ...'\",restrict 只读监控公钥（绝不删除远端原有登录公钥）。若不希望向远端 authorized_keys 添加任何内容，请改用仓库 classic 普通版分支。")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)

                Toggle(isOn: $vm.importKnownHostsFingerprints) {
                    Text(verbatim: "默认从 ~/.ssh/known_hosts 导入所选主机的公钥指纹（Ed25519 / ECDSA / RSA，HMAC 校验保护）")
                }
                .font(.system(size: 12))
                .disabled(vm.isBusy)

                if vm.isFirstLaunch {
                    Toggle("导入完成后打开「管理主机与密钥库」以便微调配额或补扫指纹", isOn: $vm.openVaultAfterImport)
                        .font(.system(size: 12))
                        .disabled(vm.isBusy)
                }

                HStack(spacing: 8) {
                    if let status = vm.statusText {
                        Text(verbatim: status)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .help(Text(verbatim: status))
                    }
                    Spacer(minLength: 8)
                    Button(vm.isFirstLaunch ? "跳过（稍后手动添加）" : "取消") {
                        vm.cancel()
                    }
                    .disabled(vm.isBusy)
                    .fixedSize(horizontal: true, vertical: false)

                    Button(vm.isBusy ? "正在生成并部署 SE 受限密钥..." : "生成 SE 密钥并加入监控（\(vm.selectedCount) 台）") {
                        vm.confirmSelection()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(vm.selectedCount == 0 || vm.isBusy || !HardwareSEP384.isAvailable)
                    .fixedSize(horizontal: true, vertical: false)
                }
                .frame(height: 28)
                .padding(.top, 4)
            }
            .padding(16)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
