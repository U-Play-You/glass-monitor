import Darwin
import Foundation

public enum PrivateSSHAgentError: Error, LocalizedError {
    case agentStartFailed(String)
    case agentSyncFailed(String)
    case keyImportFailed(String)
    case passphraseRequired
    case incorrectPassphrase
    case scanFailed(String)

    public var errorDescription: String? {
        switch self {
        case .agentStartFailed(let msg): return "私有 ssh-agent 启动失败：\(msg)"
        case .agentSyncFailed(let msg): return "私有 ssh-agent 同步/撤销失败：\(msg)"
        case .keyImportFailed(let msg): return "SSH 私钥导入失败：\(msg)"
        case .passphraseRequired: return "私钥受口令保护，请输入口令以一次性解密并转存至内置加密数据库"
        case .incorrectPassphrase: return "私钥口令不正确，无法解密"
        case .scanFailed(let msg): return "主机指纹扫描失败：\(msg)"
        }
    }
}

/// Shared bounded subprocess runner with:
/// - Concurrent stdout/stderr draining & strict byte caps (prevents pipe deadlocks & OOM)
/// - Race-free Task cancellation (tracks `cancelledBeforeSpawn` + `Process` handle, never kills stale PIDs)
/// - SIGTERM -> 0.5s -> SIGKILL timeout escalation only while `proc.isRunning`
/// - Explicit `ioGroup.wait` timeout verification
public enum BoundedProcessRunner {
    public struct Output: Sendable {
        public let exitCode: Int32
        public let stdout: String
        public let stderr: String
        public let timedOut: Bool
        public let ioTruncated: Bool
    }

    private final class CancellationBox: @unchecked Sendable {
        private let lock = NSLock()
        private var cancelled = false
        private var process: Process?

        func attach(_ proc: Process) -> Bool {
            lock.withLock {
                if cancelled { return false }
                self.process = proc
                return true
            }
        }

        func detach() {
            lock.withLock {
                self.process = nil
            }
        }

        func cancel() {
            let proc: Process? = lock.withLock {
                cancelled = true
                return process
            }
            guard let proc, proc.isRunning else { return }
            proc.terminate()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.3) {
                if proc.isRunning {
                    _ = Darwin.kill(proc.processIdentifier, SIGKILL)
                }
            }
        }
    }

    public static func runSync(
        executable: String,
        arguments: [String],
        env: [String: String],
        stdinData: Data? = nil,
        timeoutSeconds: TimeInterval = 8.0,
        maxStdoutBytes: Int = 262_144,
        maxStderrBytes: Int = 65_536
    ) -> Output {
        runInternal(
            executable: executable,
            arguments: arguments,
            env: env,
            stdinData: stdinData,
            timeoutSeconds: timeoutSeconds,
            maxStdoutBytes: maxStdoutBytes,
            maxStderrBytes: maxStderrBytes,
            cancelBox: nil
        )
    }

    public static func runAsync(
        executable: String,
        arguments: [String],
        env: [String: String],
        stdinData: Data? = nil,
        timeoutSeconds: TimeInterval = 8.0,
        maxStdoutBytes: Int = 262_144,
        maxStderrBytes: Int = 65_536
    ) async -> Output {
        let box = CancellationBox()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { cont in
                DispatchQueue.global(qos: .utility).async {
                    let res = runInternal(
                        executable: executable,
                        arguments: arguments,
                        env: env,
                        stdinData: stdinData,
                        timeoutSeconds: timeoutSeconds,
                        maxStdoutBytes: maxStdoutBytes,
                        maxStderrBytes: maxStderrBytes,
                        cancelBox: box
                    )
                    cont.resume(returning: res)
                }
            }
        } onCancel: {
            box.cancel()
        }
    }

    private static func runInternal(
        executable: String,
        arguments: [String],
        env: [String: String],
        stdinData: Data?,
        timeoutSeconds: TimeInterval,
        maxStdoutBytes: Int,
        maxStderrBytes: Int,
        cancelBox: CancellationBox?
    ) -> Output {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        proc.environment = env

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        var stdinPipe: Pipe? = nil
        if stdinData != nil {
            let p = Pipe()
            proc.standardInput = p
            stdinPipe = p
        } else {
            proc.standardInput = FileHandle.nullDevice
        }

        if let box = cancelBox, !box.attach(proc) {
            try? stdoutPipe.fileHandleForReading.close()
            try? stderrPipe.fileHandleForReading.close()
            try? stdinPipe?.fileHandleForWriting.close()
            return Output(exitCode: 130, stdout: "", stderr: "Cancelled", timedOut: false, ioTruncated: false)
        }
        defer { cancelBox?.detach() }

        do {
            try proc.run()
        } catch {
            try? stdoutPipe.fileHandleForReading.close()
            try? stderrPipe.fileHandleForReading.close()
            try? stdinPipe?.fileHandleForWriting.close()
            return Output(exitCode: 127, stdout: "", stderr: error.localizedDescription, timedOut: false, ioTruncated: false)
        }

        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let ioGroup = DispatchGroup()
        let stateLock = NSLock()
        var outBytes = Data()
        var errBytes = Data()
        var didTimeout = false

        ioGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = readCapped(stdoutPipe.fileHandleForReading, limit: maxStdoutBytes)
            stateLock.withLock { outBytes = data }
            ioGroup.leave()
        }

        ioGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = readCapped(stderrPipe.fileHandleForReading, limit: maxStderrBytes)
            stateLock.withLock { errBytes = data }
            ioGroup.leave()
        }

        if let data = stdinData, let sp = stdinPipe {
            ioGroup.enter()
            DispatchQueue.global(qos: .utility).async {
                try? sp.fileHandleForWriting.write(contentsOf: data)
                try? sp.fileHandleForWriting.close()
                ioGroup.leave()
            }
        }

        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + max(0.5, timeoutSeconds))
        timer.setEventHandler {
            if proc.isRunning {
                stateLock.withLock { didTimeout = true }
                proc.terminate()
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.5) {
                    if proc.isRunning {
                        _ = Darwin.kill(proc.processIdentifier, SIGKILL)
                    }
                }
            }
        }
        timer.resume()

        proc.waitUntilExit()
        timer.cancel()
        let ioWaitResult = ioGroup.wait(timeout: .now() + 2.0)
        let ioIncomplete = (ioWaitResult == .timedOut)

        try? stdoutPipe.fileHandleForReading.close()
        try? stderrPipe.fileHandleForReading.close()

        let finalOut = stateLock.withLock { outBytes }
        let finalErr = stateLock.withLock { errBytes }
        let timedOut = stateLock.withLock { didTimeout }

        return Output(
            exitCode: (timedOut || ioIncomplete) ? 124 : proc.terminationStatus,
            stdout: String(data: finalOut, encoding: .utf8) ?? "",
            stderr: timedOut ? "Process timeout" : (ioIncomplete ? "I/O drain timeout" : (String(data: finalErr, encoding: .utf8) ?? "")),
            timedOut: timedOut || ioIncomplete,
            ioTruncated: ioIncomplete
        )
    }

    private static func readCapped(_ handle: FileHandle, limit: Int) -> Data {
        var acc = Data()
        while true {
            guard let chunk = try? handle.read(upToCount: 8192), !chunk.isEmpty else {
                break
            }
            if acc.count < limit {
                let take = min(chunk.count, limit - acc.count)
                acc.append(chunk.prefix(take))
            }
        }
        return acc
    }
}

public struct InspectedSSHKey: Sendable {
    public let keyType: String
    public let publicKey: String
    public let fingerprintSHA256: String
    public let storagePayload: Data
}

/// Serialized, isolated, on-demand app-private `/usr/bin/ssh-agent` manager:
/// - Refuses key decryption/loading when `VaultCrypto.shared.isVaultLocked == true` (R-03)
/// - Explicitly distinguishes "agent has no identities" from actual `ssh-add` errors (R-06)
/// - Reference-counted activity leases (`beginActivity()`) automatically shut down `ssh-agent -D`
///   1s after SSH handshakes finish so zero background `ssh-agent` processes or decrypted RAM keys linger while idle
/// - Rolls back (terminates agent) on any partial sync failure and verifies post-load fingerprints on single-key load
public final class PrivateSSHAgent: @unchecked Sendable {
    public final class ActivityToken: @unchecked Sendable {
        private let onRelease: @Sendable () -> Void
        private let lock = NSLock()
        private var released = false

        fileprivate init(onRelease: @escaping @Sendable () -> Void) {
            self.onRelease = onRelease
        }

        public func release() {
            let shouldInvoke: Bool = lock.withLock {
                if released { return false }
                released = true
                return true
            }
            if shouldInvoke {
                onRelease()
            }
        }

        deinit {
            release()
        }
    }

    public static let shared = PrivateSSHAgent()
    public static let appleKeychainMarker = "GM-APPLE-KEYCHAIN-PATH-V1:\n"

    public static func parseAppleKeychainReference(from data: Data) -> String? {
        guard let text = String(data: data, encoding: .utf8),
              text.hasPrefix(appleKeychainMarker) else { return nil }
        let path = text.dropFirst(appleKeychainMarker.count)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return path.isEmpty ? nil : path
    }

    private let queue = DispatchQueue(label: "com.uplayyou.glassmonitor.private-agent")
    private var agentProcess: Process?
    private var socketPath: String?
    private var selectorURLsByKeyId: [String: URL] = [:]
    private var activeActivityCount: Int = 0
    private var idleShutdownWorkItem: DispatchWorkItem?

    private let keyLifetimeSeconds = 300
    private let idleShutdownGraceSeconds: TimeInterval = 1.0

    private init() {}

    /// Acquire a scoped activity lease for an in-flight SSH operation; once all leases release,
    /// `ssh-agent -D` automatically shuts down after `idleShutdownGraceSeconds`.
    public func beginActivity() -> ActivityToken {
        queue.sync {
            idleShutdownWorkItem?.cancel()
            idleShutdownWorkItem = nil
            activeActivityCount += 1
        }
        return ActivityToken { [weak self] in
            self?.endActivity()
        }
    }

    private func endActivity() {
        queue.async { [weak self] in
            guard let self else { return }
            self.activeActivityCount = max(0, self.activeActivityCount - 1)
            guard self.activeActivityCount == 0 else { return }
            self.scheduleIdleShutdownLocked()
        }
    }

    private func scheduleIdleShutdownLocked() {
        idleShutdownWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.activeActivityCount == 0 else { return }
            self.idleShutdownWorkItem = nil
            self.terminateAndPurgeSelectorsLocked()
        }
        idleShutdownWorkItem = work
        queue.asyncAfter(deadline: .now() + idleShutdownGraceSeconds, execute: work)
    }

    /// Re-synchronize active keys ONLY if another concurrent SSH activity is still holding the agent open;
    /// otherwise let the pending idle shutdown tear down the entire agent cleanly without redundant key reloads.
    public func resyncIfBusy(activeKeyIds: Set<String>) {
        let isBusy: Bool = queue.sync { activeActivityCount > 0 }
        if isBusy {
            _ = try? syncActiveKeys(activeKeyIds: activeKeyIds)
        }
    }

    public func ensureRunning() throws -> String {
        try queue.sync { try ensureRunningLocked() }
    }

    @discardableResult
    public func syncActiveKeys(activeKeyIds: Set<String>) throws -> [String: String] {
        try queue.sync {
            let allKeys = MonitorDatabase.shared.listManagedKeys()
            let targetKeys = allKeys.filter { activeKeyIds.contains($0.id) }

            let validIds = Set(targetKeys.map(\.id))
            for (oldId, url) in selectorURLsByKeyId where !validIds.contains(oldId) {
                try? FileManager.default.removeItem(at: url)
                selectorURLsByKeyId.removeValue(forKey: oldId)
            }

            if targetKeys.isEmpty {
                if activeActivityCount == 0 {
                    terminateAndPurgeSelectorsLocked()
                } else {
                    try clearAllIdentitiesLocked()
                }
                return [:]
            }

            guard !VaultCrypto.shared.isVaultLocked else {
                throw VaultSecurityError.vaultLocked
            }

            let sock = try ensureRunningLocked()
            let clearRes = BoundedProcessRunner.runSync(
                executable: "/usr/bin/ssh-add",
                arguments: ["-D"],
                env: agentEnv(sock: sock),
                timeoutSeconds: 4.0
            )
            let activeSock: String
            if clearRes.exitCode != 0 {
                terminateAgentLocked()
                activeSock = try ensureRunningLocked()
            } else {
                activeSock = sock
            }

            var failedKeyErrors: [String: String] = [:]
            do {
                var expectedFPs: Set<String> = []
                for key in targetKeys {
                    guard !VaultCrypto.shared.isVaultLocked else {
                        throw VaultSecurityError.vaultLocked
                    }
                    do {
                        var pem = try MonitorDatabase.shared.loadDecryptedKeyPEM(id: key.id)
                        defer { VaultCrypto.zeroMemory(&pem) }
                        try addDecryptedPayloadLocked(&pem, toSock: activeSock)
                        let pubURL = try writePublicKeySelectorFileLocked(for: key)
                        selectorURLsByKeyId[key.id] = pubURL
                        expectedFPs.insert(key.fingerprintSHA256)
                    } catch VaultSecurityError.vaultLocked {
                        throw VaultSecurityError.vaultLocked
                    } catch {
                        // Isolate single-key failures so one legacy/corrupted key never takes down other healthy hosts.
                        failedKeyErrors[key.id] = error.localizedDescription
                        if let stalePub = selectorURLsByKeyId.removeValue(forKey: key.id) {
                            try? FileManager.default.removeItem(at: stalePub)
                        }
                    }
                }

                let loadedFPs = try queryLoadedFingerprintsLocked(sock: activeSock)
                guard loadedFPs == expectedFPs else {
                    throw PrivateSSHAgentError.agentSyncFailed("私有 ssh-agent 指纹核验不一致")
                }
                return failedKeyErrors
            } catch {
                // Roll back completely on any agent-level integrity failure so no stale/partial identities remain (R-06)
                terminateAgentLocked()
                throw error
            }
        }
    }

    public func ensureSingleKeyLoaded(keyId: String) throws -> (socketPath: String, pubSelectorURL: URL) {
        try queue.sync {
            guard !VaultCrypto.shared.isVaultLocked else {
                throw VaultSecurityError.vaultLocked
            }
            guard let key = MonitorDatabase.shared.listManagedKeys().first(where: { $0.id == keyId }) else {
                throw PrivateSSHAgentError.agentSyncFailed("密钥不存在或元数据校验失败")
            }
            let sock = try ensureRunningLocked()
            let loaded = try queryLoadedFingerprintsLocked(sock: sock)
            if !loaded.contains(key.fingerprintSHA256) {
                var pem = try MonitorDatabase.shared.loadDecryptedKeyPEM(id: key.id)
                defer { VaultCrypto.zeroMemory(&pem) }
                try addDecryptedPayloadLocked(&pem, toSock: sock)
                // Post-load verification (R-06)
                let postLoaded = try queryLoadedFingerprintsLocked(sock: sock)
                guard postLoaded.contains(key.fingerprintSHA256) else {
                    throw PrivateSSHAgentError.agentSyncFailed("单密钥加载后指纹核验失败")
                }
            }
            let pubURL = try writePublicKeySelectorFileLocked(for: key)
            selectorURLsByKeyId[key.id] = pubURL
            return (sock, pubURL)
        }
    }

    public func clearAllIdentities() {
        queue.sync {
            try? clearAllIdentitiesLocked()
        }
    }

    public func shutdown() {
        queue.sync {
            idleShutdownWorkItem?.cancel()
            idleShutdownWorkItem = nil
            terminateAndPurgeSelectorsLocked()
        }
    }

    /// Inspect a key file on disk and return an unencrypted PEM payload ready to be sealed inside
    /// the app's own AES-256-GCM encrypted SQLite vault (never modifies the original file on disk,
    /// and never stores external disk path pointers).
    /// - If the key is passphrase-protected and `passphrase == nil`, throws `.passphraseRequired`.
    /// - If `passphrase` is provided, strips the passphrase on an ephemeral `0600` copy via `ssh-keygen` + `SSH_ASKPASS`,
    ///   zero-overwrites and unlinks all ephemeral files, validates the decrypted PEM, and returns it.
    public func inspectKeyFile(at url: URL, passphrase: String? = nil) throws -> InspectedSSHKey {
        let canonical = url.standardizedFileURL.path
        var st = stat()
        guard lstat(canonical, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == getuid(),
              st.st_size >= 64,
              st.st_size <= 65_536 else {
            throw PrivateSSHAgentError.keyImportFailed("私钥文件无效、为符号链接或大小超出范围")
        }

        var data = try Data(contentsOf: URL(fileURLWithPath: canonical))
        defer { VaultCrypto.zeroMemory(&data) }
        return try inspectPEMData(data, passphrase: passphrase)
    }

    /// Inspect raw PEM bytes (from file, clipboard, or pasted text) and return an unencrypted PEM payload
    /// ready to be sealed inside the app's own AES-256-GCM encrypted SQLite vault.
    public func inspectPEMData(_ rawInput: Data, passphrase: String? = nil) throws -> InspectedSSHKey {
        guard rawInput.count >= 64, rawInput.count <= 65_536 else {
            throw PrivateSSHAgentError.keyImportFailed("私钥长度异常（允许 64 B – 64 KiB）")
        }

        if let pass = passphrase {
            return try decryptAndInspectPEM(rawInput, passphrase: pass)
        }

        var data = rawInput
        do {
            let inspected = try validateAndInspectPEM(&data)
            return InspectedSSHKey(
                keyType: inspected.keyType,
                publicKey: inspected.publicKey,
                fingerprintSHA256: inspected.fingerprintSHA256,
                storagePayload: data
            )
        } catch let pemErr {
            VaultCrypto.zeroMemory(&data)
            if isPassphraseProtectedPEM(rawInput) {
                throw PrivateSSHAgentError.passphraseRequired
            }
            throw pemErr
        }
    }

    /// Generate a brand-new dedicated `ecdsa-sha2-nistp384` keypair ephemerally inside the private runtime dir,
    /// read its unencrypted PEM into memory, securely shred & unlink all temp files, and return it
    /// for AES-256-GCM vault storage (never touches `~/.ssh/`).
    public func generateDedicatedECDSAP384Key(comment: String = "glassmonitor") throws -> InspectedSSHKey {
        try SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)
        let token = VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 6)
        let keyURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("gen-\(token)")
        let pubURL = URL(fileURLWithPath: keyURL.path + ".pub")
        defer {
            SecureFS.secureDeleteFile(keyURL)
            SecureFS.secureDeleteFile(pubURL)
        }

        let cleanComment = String(
            comment.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." || $0 == "@") }
                .prefix(48)
        )
        let effectiveComment = cleanComment.isEmpty ? "glassmonitor" : cleanComment

        let res = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-keygen",
            arguments: ["-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", effectiveComment, "-f", keyURL.path],
            env: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 6.0
        )
        guard res.exitCode == 0 else {
            let err = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw PrivateSSHAgentError.keyImportFailed(err.isEmpty ? "ssh-keygen 生成 ECDSA P-384 密钥失败" : err)
        }

        var pem = try Data(contentsOf: keyURL)
        do {
            let inspected = try validateAndInspectPEM(&pem)
            return InspectedSSHKey(
                keyType: inspected.keyType,
                publicKey: inspected.publicKey,
                fingerprintSHA256: inspected.fingerprintSHA256,
                storagePayload: pem
            )
        } catch {
            VaultCrypto.zeroMemory(&pem)
            throw error
        }
    }

    private func isPassphraseProtectedPEM(_ rawPEM: Data) -> Bool {
        guard (try? SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)) != nil else {
            return false
        }
        let token = VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 6)
        let probeURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("chk-\(token)")
        defer { SecureFS.secureDeleteFile(probeURL) }

        var payload = rawPEM
        defer { VaultCrypto.zeroMemory(&payload) }
        if payload.last != 0x0A { payload.append(0x0A) }
        guard (try? SecureFS.writePrivateFile(payload, to: probeURL, mode: 0o600, excludeFromBackup: true)) != nil else {
            return false
        }

        let res = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-keygen",
            arguments: ["-y", "-P", "", "-f", probeURL.path],
            env: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 4.0
        )
        let combined = (res.stdout + "\n" + res.stderr).lowercased()
        return combined.contains("incorrect passphrase")
    }

    private func decryptAndInspectPEM(_ encryptedPEM: Data, passphrase: String) throws -> InspectedSSHKey {
        guard !passphrase.isEmpty else {
            throw PrivateSSHAgentError.incorrectPassphrase
        }
        try SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)
        let token = VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 6)
        let tmpKeyURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("dec-\(token)")
        let tmpPassURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("pwd-\(token)")
        let tmpAskURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("ask-\(token).sh")
        defer {
            SecureFS.secureDeleteFile(tmpKeyURL)
            SecureFS.secureDeleteFile(tmpPassURL)
            SecureFS.secureDeleteFile(tmpAskURL)
        }

        var keyCopy = encryptedPEM
        defer { VaultCrypto.zeroMemory(&keyCopy) }
        if keyCopy.last != 0x0A { keyCopy.append(0x0A) }
        try SecureFS.writePrivateFile(keyCopy, to: tmpKeyURL, mode: 0o600, excludeFromBackup: true)

        var passData = Data((passphrase + "\n").utf8)
        defer { VaultCrypto.zeroMemory(&passData) }
        try SecureFS.writePrivateFile(passData, to: tmpPassURL, mode: 0o600, excludeFromBackup: true)

        let askScript = Data("#!/bin/sh\nexec /bin/cat -- \"$GM_ASKPASS_FILE\"\n".utf8)
        try SecureFS.writePrivateFile(askScript, to: tmpAskURL, mode: 0o700, excludeFromBackup: true)

        let res = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-keygen",
            arguments: ["-p", "-N", "", "-f", tmpKeyURL.path, "-q"],
            env: [
                "PATH": "/usr/bin:/bin",
                "SSH_ASKPASS": tmpAskURL.path,
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": ":0",
                "GM_ASKPASS_FILE": tmpPassURL.path,
            ],
            timeoutSeconds: 5.0
        )
        guard res.exitCode == 0 else {
            let combined = (res.stdout + "\n" + res.stderr).lowercased()
            if combined.contains("incorrect passphrase") {
                throw PrivateSSHAgentError.incorrectPassphrase
            }
            let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw PrivateSSHAgentError.keyImportFailed(msg.isEmpty ? "解密私钥失败（exit \(res.exitCode)）" : msg)
        }

        var decryptedPEM = try Data(contentsOf: tmpKeyURL)
        do {
            let inspected = try validateAndInspectPEM(&decryptedPEM)
            return InspectedSSHKey(
                keyType: inspected.keyType,
                publicKey: inspected.publicKey,
                fingerprintSHA256: inspected.fingerprintSHA256,
                storagePayload: decryptedPEM
            )
        } catch {
            VaultCrypto.zeroMemory(&decryptedPEM)
            throw error
        }
    }

    private func addDecryptedPayloadLocked(_ payload: inout Data, toSock sock: String) throws {
        if let legacyPath = Self.parseAppleKeychainReference(from: payload) {
            throw PrivateSSHAgentError.agentSyncFailed(
                "检测到旧版外部路径引用（\(legacyPath)），当前版本已统一将私钥存于内置加密库；请撤销后重新导入（支持输入口令自动解密转存）或生成专用 ECDSA P-384 密钥"
            )
        }

        if payload.last != 0x0A { payload.append(0x0A) }
        let addRes = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-add",
            arguments: ["-t", "\(keyLifetimeSeconds)", "-"],
            env: agentEnv(sock: sock),
            stdinData: payload,
            timeoutSeconds: 4.0
        )
        guard addRes.exitCode == 0 else {
            throw PrivateSSHAgentError.agentSyncFailed(
                addRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }
    }

    public func validateAndInspectPEM(_ rawPEM: inout Data) throws -> (keyType: String, publicKey: String, fingerprintSHA256: String) {
        guard rawPEM.count >= 64, rawPEM.count <= 65_536 else {
            throw PrivateSSHAgentError.keyImportFailed("私钥长度异常（允许 64 B – 64 KiB）")
        }
        try SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)
        let probeSock = SecureFS.agentRuntimeDirectory.appendingPathComponent("p-\(VaultCrypto.shortHexHash(UUID().uuidString, bytes: 4)).sock")
        try SecureFS.validateSocketPathLength(probeSock.path)

        let agent = Process()
        agent.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-agent")
        agent.arguments = ["-D", "-a", probeSock.path]
        agent.standardInput = FileHandle.nullDevice
        agent.standardOutput = FileHandle.nullDevice
        agent.standardError = FileHandle.nullDevice
        try agent.run()
        defer {
            if agent.isRunning {
                agent.terminate()
                let deadline = Date().addingTimeInterval(0.5)
                while agent.isRunning && Date() < deadline { usleep(20_000) }
                if agent.isRunning { _ = Darwin.kill(agent.processIdentifier, SIGKILL) }
                agent.waitUntilExit()
            }
            try? FileManager.default.removeItem(at: probeSock)
        }

        let deadline = Date().addingTimeInterval(1.2)
        while !SecureFS.verifyPrivateSocket(probeSock.path) && Date() < deadline {
            usleep(20_000)
        }
        guard agent.isRunning && SecureFS.verifyPrivateSocket(probeSock.path) else {
            throw PrivateSSHAgentError.keyImportFailed("临时验证 agent 未能建立安全 socket")
        }

        // Strict empty-agent verification (distinguishing "no identities" from real ssh-add errors, R-06)
        let preFPs = try queryLoadedFingerprintsLocked(sock: probeSock.path)
        guard preFPs.isEmpty else {
            throw PrivateSSHAgentError.keyImportFailed("临时验证 agent 状态异常（预期为空）")
        }

        if rawPEM.last != 0x0A { rawPEM.append(0x0A) }
        let env = agentEnv(sock: probeSock.path)
        let addRes = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-add",
            arguments: ["-t", "60", "-"],
            env: env,
            stdinData: rawPEM,
            timeoutSeconds: 4.0
        )
        guard addRes.exitCode == 0 else {
            let err = addRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw PrivateSSHAgentError.keyImportFailed(
                err.isEmpty ? "私钥格式无效或带有密码短语（暂仅支持无密码短语私钥）" : err
            )
        }

        let listRes = BoundedProcessRunner.runSync(executable: "/usr/bin/ssh-add", arguments: ["-L"], env: env, timeoutSeconds: 3.0)
        let lines = listRes.stdout
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard listRes.exitCode == 0, lines.count == 1, let firstLine = lines.first else {
            throw PrivateSSHAgentError.keyImportFailed("私钥文件必须仅包含单个有效 SSH 私钥")
        }

        let parts = firstLine.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2 else {
            throw PrivateSSHAgentError.keyImportFailed("公钥格式异常")
        }
        let keyType = String(parts[0])
        let pubB64 = String(parts[1])
        guard SSHInputValidator.isSafeKeyType(keyType),
              SSHInputValidator.isSafePublicKeyBase64(pubB64),
              let fp = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pubB64)") else {
            throw PrivateSSHAgentError.keyImportFailed("无法计算有效 SHA256 指纹")
        }
        return (keyType, pubB64, fp)
    }

    public func scanHostFingerprints(host: String, port: Int) async throws -> [TrustedHostFingerprint] {
        guard SSHInputValidator.isSafeHostOrAlias(host), (1...65535).contains(port) else {
            throw PrivateSSHAgentError.scanFailed("主机名或端口格式不合法")
        }
        let res = await BoundedProcessRunner.runAsync(
            executable: "/usr/bin/ssh-keyscan",
            arguments: ["-T", "4", "-t", "rsa", "-p", "\(port)", "--", host],
            env: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 7.0,
            maxStdoutBytes: 65_536,
            maxStderrBytes: 16_384
        )
        guard res.exitCode == 0 else {
            throw PrivateSSHAgentError.scanFailed(res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        var out: [TrustedHostFingerprint] = []
        for rawLine in res.stdout.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 3 else { continue }
            let keyType = String(parts[1])
            let pubB64 = String(parts[2])
            guard keyType == "ssh-rsa",
                  SSHInputValidator.isSafeKeyType(keyType),
                  SSHInputValidator.isSafePublicKeyBase64(pubB64),
                  let sha = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pubB64)") else { continue }
            out.append(TrustedHostFingerprint(
                host: host,
                port: port,
                isHostKeyAlias: false,
                keyType: keyType,
                publicKey: pubB64,
                fingerprintSHA256: sha,
                trustOrigin: .manualVerified
            ))
        }
        if out.isEmpty {
            throw PrivateSSHAgentError.scanFailed("未扫描到 ssh-rsa 主机公钥（目标不可达、端口错误或主机未启用 RSA）")
        }
        return out
    }

    /// Look up an existing `ssh-rsa` host public key in `~/.ssh/known_hosts` using `ssh-keygen -F`
    /// (supports both plaintext and `HashKnownHosts` hashed entries; skips `@revoked` and `@cert-authority`).
    public func lookupRSAFingerprintInUserKnownHosts(
        host: String,
        port: Int,
        isHostKeyAlias: Bool
    ) async -> TrustedHostFingerprint? {
        guard SSHInputValidator.isSafeHostOrAlias(host), (1...65535).contains(port) else { return nil }
        let knownHostsURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".ssh", isDirectory: true)
            .appendingPathComponent("known_hosts")
        guard FileManager.default.fileExists(atPath: knownHostsURL.path),
              let rv = try? knownHostsURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              rv.isRegularFile == true,
              let size = rv.fileSize,
              size > 0 && size <= 4_194_304 else {
            return nil
        }

        let target = (isHostKeyAlias || port == 22) ? host : "[\(host)]:\(port)"
        let res = await BoundedProcessRunner.runAsync(
            executable: "/usr/bin/ssh-keygen",
            arguments: ["-F", target, "-f", knownHostsURL.path],
            env: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 2.0,
            maxStdoutBytes: 65_536,
            maxStderrBytes: 8_192
        )
        guard res.exitCode == 0 else { return nil }

        for rawLine in res.stdout.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("@") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 3 else { continue }
            let keyType = String(parts[1])
            let pubB64 = String(parts[2])
            guard keyType == "ssh-rsa",
                  SSHInputValidator.isSafePublicKeyBase64(pubB64),
                  let sha = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pubB64)") else {
                continue
            }
            return TrustedHostFingerprint(
                host: host,
                port: port,
                isHostKeyAlias: isHostKeyAlias,
                keyType: keyType,
                publicKey: pubB64,
                fingerprintSHA256: sha,
                trustOrigin: .manualVerified
            )
        }
        return nil
    }

    public struct UserSSHConfigResolution: Sendable {
        public let hostname: String
        public let port: Int
        public let username: String?
        public let hostKeyAlias: String?
        public let identityFiles: [String]
    }

    /// One-time resolution against user `~/.ssh/config` using `ssh -G` (ONLY used during first-launch bootstrap
    /// or explicit user-triggered `~/.ssh/config` import — never called during routine SSH telemetry polling!).
    public func resolveFromUserSSHConfigOnce(
        for sshHost: String,
        port: Int?,
        username: String?
    ) async -> UserSSHConfigResolution? {
        guard SSHInputValidator.isSafeHostOrAlias(sshHost) else { return nil }
        var args: [String] = ["-G"]
        if let port, (1...65535).contains(port) {
            args.append(contentsOf: ["-p", "\(port)"])
        }
        if let user = username?.trimmingCharacters(in: .whitespacesAndNewlines),
           SSHInputValidator.isSafeUsername(user) {
            args.append(contentsOf: ["-l", user])
        }
        args.append(contentsOf: ["--", sshHost])

        let out = await BoundedProcessRunner.runAsync(
            executable: "/usr/bin/ssh",
            arguments: args,
            env: ["PATH": "/usr/bin:/bin", "HOME": FileManager.default.homeDirectoryForCurrentUser.path],
            timeoutSeconds: 2.0,
            maxStdoutBytes: 32_768,
            maxStderrBytes: 8_192
        )
        guard out.exitCode == 0 else { return nil }

        var resolvedHost = sshHost
        var resolvedPort = port ?? 22
        var resolvedUser = username?.trimmingCharacters(in: .whitespacesAndNewlines)
        if resolvedUser?.isEmpty == true { resolvedUser = nil }
        var hostKeyAlias: String? = nil
        var idPaths: [String] = []
        var seen: Set<String> = []

        for line in out.stdout.components(separatedBy: .newlines) {
            if line.hasPrefix("hostname ") {
                let h = String(line.dropFirst("hostname ".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if SSHInputValidator.isSafeHostOrAlias(h) { resolvedHost = h }
            } else if port == nil && line.hasPrefix("port ") {
                if let p = Int(String(line.dropFirst("port ".count)).trimmingCharacters(in: .whitespacesAndNewlines)),
                   (1...65535).contains(p) {
                    resolvedPort = p
                }
            } else if resolvedUser == nil && line.hasPrefix("user ") {
                let u = String(line.dropFirst("user ".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if SSHInputValidator.isSafeUsername(u) { resolvedUser = u }
            } else if line.hasPrefix("hostkeyalias ") {
                let a = String(line.dropFirst("hostkeyalias ".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !a.isEmpty && a != "none" && SSHInputValidator.isSafeHostOrAlias(a) {
                    hostKeyAlias = a
                }
            } else if line.hasPrefix("identityfile ") {
                let raw = String(line.dropFirst("identityfile ".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !raw.isEmpty else { continue }
                let expanded = (raw as NSString).expandingTildeInPath
                if seen.insert(expanded).inserted {
                    idPaths.append(expanded)
                }
            }
        }
        return UserSSHConfigResolution(
            hostname: resolvedHost,
            port: resolvedPort,
            username: resolvedUser,
            hostKeyAlias: hostKeyAlias,
            identityFiles: idPaths
        )
    }

    /// Resolve OpenSSH `IdentityFile` candidates for a host/alias in priority order using `ssh -G`.
    public func resolveCandidateIdentityFiles(for sshHost: String, port: Int?, username: String?) async -> [String] {
        (await resolveFromUserSSHConfigOnce(for: sshHost, port: port, username: username))?.identityFiles ?? []
    }

    // MARK: - Locked Internals

    private func ensureRunningLocked() throws -> String {
        if let proc = agentProcess, proc.isRunning, let path = socketPath,
           SecureFS.verifyPrivateSocket(path) {
            return path
        }
        terminateAgentLocked()

        try SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)
        let sockName = "a-\(VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 4)).sock"
        let sockURL = SecureFS.agentRuntimeDirectory.appendingPathComponent(sockName)
        try SecureFS.validateSocketPathLength(sockURL.path)
        try? FileManager.default.removeItem(at: sockURL)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-agent")
        proc.arguments = ["-D", "-a", sockURL.path]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()

        let deadline = Date().addingTimeInterval(1.5)
        while !SecureFS.verifyPrivateSocket(sockURL.path) && Date() < deadline {
            usleep(20_000)
        }
        guard proc.isRunning && SecureFS.verifyPrivateSocket(sockURL.path) else {
            if proc.isRunning { proc.terminate(); proc.waitUntilExit() }
            try? FileManager.default.removeItem(at: sockURL)
            throw PrivateSSHAgentError.agentStartFailed("socket 未通过安全校验")
        }

        self.agentProcess = proc
        self.socketPath = sockURL.path
        let pidURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("agent.pid")
        try? SecureFS.writePrivateFile(Data("\(proc.processIdentifier)\n".utf8), to: pidURL, mode: 0o600, excludeFromBackup: true)
        return sockURL.path
    }

    private func clearAllIdentitiesLocked() throws {
        guard let proc = agentProcess, proc.isRunning, let sock = socketPath,
              SecureFS.verifyPrivateSocket(sock) else {
            terminateAgentLocked()
            return
        }
        let res = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-add",
            arguments: ["-D"],
            env: agentEnv(sock: sock),
            timeoutSeconds: 4.0
        )
        let remaining = try? queryLoadedFingerprintsLocked(sock: sock)
        if res.exitCode != 0 || remaining == nil || !(remaining?.isEmpty ?? false) {
            terminateAgentLocked()
        }
    }

    private func terminateAndPurgeSelectorsLocked() {
        terminateAgentLocked()
        for (_, url) in selectorURLsByKeyId {
            try? FileManager.default.removeItem(at: url)
        }
        selectorURLsByKeyId.removeAll()
    }

    private func terminateAgentLocked() {
        if let proc = agentProcess {
            if proc.isRunning {
                proc.terminate()
                let deadline = Date().addingTimeInterval(0.5)
                while proc.isRunning && Date() < deadline { usleep(20_000) }
                if proc.isRunning { _ = Darwin.kill(proc.processIdentifier, SIGKILL) }
                proc.waitUntilExit()
            }
            agentProcess = nil
        }
        if let sock = socketPath {
            try? FileManager.default.removeItem(atPath: sock)
            socketPath = nil
        }
        let pidURL = SecureFS.agentRuntimeDirectory.appendingPathComponent("agent.pid")
        try? FileManager.default.removeItem(at: pidURL)
    }

    /// Distinguish empty agent (`exit 1` + `"no identities"`) from genuine `ssh-add` failures (R-06).
    private func queryLoadedFingerprintsLocked(sock: String) throws -> Set<String> {
        let res = BoundedProcessRunner.runSync(
            executable: "/usr/bin/ssh-add",
            arguments: ["-l", "-E", "sha256"],
            env: agentEnv(sock: sock),
            timeoutSeconds: 3.0
        )
        if res.exitCode == 1 {
            let combined = (res.stdout + "\n" + res.stderr).lowercased()
            if combined.contains("no identities") {
                return []
            }
            throw PrivateSSHAgentError.agentSyncFailed("ssh-add 查询失败：\(combined.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        guard res.exitCode == 0 else {
            throw PrivateSSHAgentError.agentSyncFailed("ssh-add 返回错误码 \(res.exitCode)")
        }
        var fps: Set<String> = []
        for line in res.stdout.components(separatedBy: .newlines) {
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            if parts.count >= 2, parts[1].hasPrefix("SHA256:") {
                fps.insert(String(parts[1]))
            }
        }
        return fps
    }

    private func writePublicKeySelectorFileLocked(for key: ManagedSSHKey) throws -> URL {
        let safeId = key.id.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        let url = SecureFS.agentRuntimeDirectory.appendingPathComponent("pub-\(safeId).pub")
        let line = "\(key.keyType) \(key.publicKey) glassmonitor-\(safeId)\n"
        try SecureFS.writePrivateFile(Data(line.utf8), to: url, excludeFromBackup: true)
        return url
    }

    private func agentEnv(sock: String) -> [String: String] {
        [
            "SSH_AUTH_SOCK": sock,
            "SSH_ASKPASS_REQUIRE": "never",
            "DISPLAY": "",
            "PATH": "/usr/bin:/bin",
        ]
    }
}

// MARK: - Default SSH Private Key Vault Migrator

public struct SSHKeyMigrationReport: Sendable {
    public let servers: [ServerConfig]
    public let newlyImportedKeys: Int
    public let linkedServers: Int
    public let skippedReasons: [String]
}

/// Automatically migrates disk SSH private keys referenced by hosts (`IdentityFile` or `~/.ssh/config`)
/// into the AES-256-GCM + Keychain encrypted SQLite vault, deduplicating by SHA256 fingerprint.
public struct DiscoveredSSHHostCandidate: Identifiable, Sendable {
    public var id: String { server.id }
    public let server: ServerConfig
    public let detectedKeyName: String?
    public let detectedFingerprint: TrustedHostFingerprint?
}

public enum SSHKeyMigrator {
    /// Pure read-only scan of `~/.ssh/config` + `~/.ssh/known_hosts` for the interactive onboarding / import UI.
    /// Does NOT touch SQLite or Keychain until the user explicitly confirms which hosts to import.
    public static func discoverCandidatesFromUserSSHConfig() async -> [DiscoveredSSHHostCandidate] {
        let parsed = SSHConfigImporter.parseDefaultSSHConfig()
        guard !parsed.isEmpty else { return [] }

        var results: [DiscoveredSSHHostCandidate] = []
        for var srv in parsed {
            var candidateKeys: [String] = []
            if let explicit = srv.identityFile?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
                candidateKeys.append((explicit as NSString).expandingTildeInPath)
            }
            if let resolved = await PrivateSSHAgent.shared.resolveFromUserSSHConfigOnce(
                for: srv.sshHost,
                port: srv.port,
                username: srv.username
            ) {
                if srv.resolvedHostname?.isEmpty ?? true { srv.resolvedHostname = resolved.hostname }
                if srv.port == nil { srv.port = resolved.port }
                if srv.username?.isEmpty ?? true { srv.username = resolved.username }
                if srv.hostKeyAlias?.isEmpty ?? true { srv.hostKeyAlias = resolved.hostKeyAlias }
                for p in resolved.identityFiles where !candidateKeys.contains(p) {
                    candidateKeys.append(p)
                }
            } else if srv.resolvedHostname?.isEmpty ?? true {
                srv.resolvedHostname = srv.sshHost
            }

            var foundKeyPath: String? = nil
            for path in candidateKeys {
                let canonical = URL(fileURLWithPath: path).standardizedFileURL.path
                let url = URL(fileURLWithPath: canonical)
                if FileManager.default.fileExists(atPath: canonical),
                   let rv = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
                   rv.isRegularFile == true,
                   rv.isSymbolicLink != true,
                   let size = rv.fileSize,
                   size >= 64 && size <= 65_536 {
                    foundKeyPath = canonical
                    break
                }
            }
            if let kp = foundKeyPath {
                srv.identityFile = kp
            }
            let keyName = foundKeyPath.map { URL(fileURLWithPath: $0).lastPathComponent }

            let isAlias = (srv.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
            let lookupHost = isAlias ? (srv.hostKeyAlias ?? srv.effectiveHostname) : srv.effectiveHostname
            let lookupPort = (srv.port.map { (1...65535).contains($0) ? $0 : 22 }) ?? 22
            let detectedFP = await PrivateSSHAgent.shared.lookupRSAFingerprintInUserKnownHosts(
                host: lookupHost,
                port: lookupPort,
                isHostKeyAlias: isAlias
            )

            results.append(DiscoveredSSHHostCandidate(
                server: srv,
                detectedKeyName: keyName,
                detectedFingerprint: detectedFP
            ))
        }
        return results
    }

    /// Persist user-selected `~/.ssh/known_hosts` RSA fingerprints into the HMAC-verified SQLite trust store,
    /// skipping any `(host, port, isHostKeyAlias, keyType)` that already exists in SQLite (never overwrites existing trust).
    public static func importKnownHostsFingerprints(_ candidates: [TrustedHostFingerprint]) throws -> Int {
        guard !candidates.isEmpty else { return 0 }
        let existing = try MonitorDatabase.shared.listVerifiedHostFingerprints()
        let existingSlots = Set(existing.map { "\($0.host)|\($0.port)|\($0.isHostKeyAlias ? 1 : 0)|\($0.keyType)" })

        var seenNew: Set<String> = []
        var toInsert: [TrustedHostFingerprint] = []
        for fp in candidates where fp.keyType == "ssh-rsa" {
            let slot = "\(fp.host)|\(fp.port)|\(fp.isHostKeyAlias ? 1 : 0)|\(fp.keyType)"
            if !existingSlots.contains(slot), seenNew.insert(slot).inserted {
                toInsert.append(fp)
            }
        }
        guard !toInsert.isEmpty else { return 0 }
        try MonitorDatabase.shared.upsertHostFingerprintsBatch(toInsert)
        _ = try? MonitorDatabase.shared.writeControlledKnownHostsFile()
        return toInsert.count
    }

    /// One-time bootstrap / import from user `~/.ssh/config`:
    /// - If `existingServers` is empty (fresh first launch), parses `~/.ssh/config`.
    /// - Resolves each host's concrete `HostName`, `Port`, `User`, and `HostKeyAlias` ONCE from `~/.ssh/config`
    ///   and persists them in the `ServerConfig` records for SQLite + app-managed `ssh_config`.
    /// - Automatically encrypts & migrates referenced SSH private keys into the Keychain/SQLite vault.
    public static func bootstrapAndMigrateFromUserSSHConfig(existingServers: [ServerConfig]) async -> SSHKeyMigrationReport {
        var working = existingServers.isEmpty ? SSHConfigImporter.parseDefaultSSHConfig() : existingServers
        guard !working.isEmpty else {
            return SSHKeyMigrationReport(servers: [], newlyImportedKeys: 0, linkedServers: 0, skippedReasons: [])
        }

        for idx in working.indices {
            let needsResolve = (working[idx].resolvedHostname?.isEmpty ?? true)
                || working[idx].port == nil
                || (working[idx].username?.isEmpty ?? true)
            if needsResolve,
               let resolved = await PrivateSSHAgent.shared.resolveFromUserSSHConfigOnce(
                    for: working[idx].sshHost,
                    port: working[idx].port,
                    username: working[idx].username
               ) {
                if working[idx].resolvedHostname?.isEmpty ?? true {
                    working[idx].resolvedHostname = resolved.hostname
                }
                if working[idx].port == nil {
                    working[idx].port = resolved.port
                }
                if working[idx].username?.isEmpty ?? true {
                    working[idx].username = resolved.username
                }
                if working[idx].hostKeyAlias?.isEmpty ?? true {
                    working[idx].hostKeyAlias = resolved.hostKeyAlias
                }
            } else if working[idx].resolvedHostname?.isEmpty ?? true {
                working[idx].resolvedHostname = working[idx].sshHost
            }
        }

        return await migrateKeysForServers(working)
    }

    public static func migrateKeysForServers(_ inputServers: [ServerConfig]) async -> SSHKeyMigrationReport {
        guard !VaultCrypto.shared.isVaultLocked else {
            return SSHKeyMigrationReport(
                servers: inputServers,
                newlyImportedKeys: 0,
                linkedServers: 0,
                skippedReasons: ["密钥库已锁定"]
            )
        }

        var existingByFP: [String: ManagedSSHKey] = [:]
        var usedNames: Set<String> = []
        for k in MonitorDatabase.shared.listManagedKeys() {
            existingByFP[k.fingerprintSHA256] = k
            usedNames.insert(k.name)
        }

        var cacheByPath: [String: ManagedSSHKey] = [:]
        var updatedServers = inputServers
        var newlyImported = 0
        var linkedCount = 0
        var skipped: [String] = []

        for idx in updatedServers.indices {
            if let mk = updatedServers[idx].managedKeyId, !mk.isEmpty {
                continue
            }

            var candidates: [String] = []
            if let explicit = updatedServers[idx].identityFile?.trimmingCharacters(in: .whitespacesAndNewlines),
               !explicit.isEmpty {
                candidates.append((explicit as NSString).expandingTildeInPath)
            } else {
                let resolved = await PrivateSSHAgent.shared.resolveCandidateIdentityFiles(
                    for: updatedServers[idx].sshHost,
                    port: updatedServers[idx].port,
                    username: updatedServers[idx].username
                )
                candidates.append(contentsOf: resolved)
            }

            var migratedForHost = false
            var lastReason: String? = nil

            for path in candidates {
                let canonical = URL(fileURLWithPath: path).standardizedFileURL.path
                if let cached = cacheByPath[canonical] {
                    updatedServers[idx].managedKeyId = cached.id
                    updatedServers[idx].identityFile = nil
                    linkedCount += 1
                    migratedForHost = true
                    break
                }

                let url = URL(fileURLWithPath: canonical)
                guard FileManager.default.fileExists(atPath: canonical),
                      let rv = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
                      rv.isRegularFile == true,
                      rv.isSymbolicLink != true,
                      let size = rv.fileSize,
                      size >= 64 && size <= 65_536 else {
                    continue
                }

                do {
                    let inspected = try PrivateSSHAgent.shared.inspectKeyFile(at: url)
                    var payload = inspected.storagePayload
                    defer { VaultCrypto.zeroMemory(&payload) }
                    let keyRecord: ManagedSSHKey
                    if let existing = existingByFP[inspected.fingerprintSHA256] {
                        keyRecord = existing
                    } else {
                        let baseName = url.lastPathComponent.isEmpty ? updatedServers[idx].name : url.lastPathComponent
                        var finalName = baseName
                        var suffix = 2
                        while usedNames.contains(finalName) {
                            finalName = "\(baseName)-\(suffix)"
                            suffix += 1
                        }
                        let saved = try MonitorDatabase.shared.storeEncryptedKey(
                            name: finalName,
                            keyType: inspected.keyType,
                            publicKey: inspected.publicKey,
                            fingerprintSHA256: inspected.fingerprintSHA256,
                            pemData: payload
                        )
                        existingByFP[saved.fingerprintSHA256] = saved
                        usedNames.insert(saved.name)
                        newlyImported += 1
                        keyRecord = saved
                    }

                    cacheByPath[canonical] = keyRecord
                    updatedServers[idx].managedKeyId = keyRecord.id
                    updatedServers[idx].identityFile = nil
                    linkedCount += 1
                    migratedForHost = true
                    break
                } catch {
                    lastReason = "\(url.lastPathComponent): \(error.localizedDescription)"
                }
            }

            if !migratedForHost, let reason = lastReason {
                skipped.append("\(updatedServers[idx].name) (\(reason))")
            }
        }

        return SSHKeyMigrationReport(
            servers: updatedServers,
            newlyImportedKeys: newlyImported,
            linkedServers: linkedCount,
            skippedReasons: skipped
        )
    }
}
