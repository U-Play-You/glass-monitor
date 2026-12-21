import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

public func gmConstantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    if a.isEmpty { return true }
    return a.withUnsafeBytes { rawA in
        b.withUnsafeBytes { rawB in
            guard let baseA = rawA.baseAddress, let baseB = rawB.baseAddress else { return false }
            return Darwin.timingsafe_bcmp(baseA, baseB, a.count) == 0
        }
    }
}

public enum VaultSecurityError: Error, LocalizedError {
    case keychainFailure(OSStatus)
    case masterKeyMissing
    case vaultLocked
    case encryptionFailed
    case decryptionFailed
    case integrityViolation(String)
    case insecurePath(String)
    case socketPathTooLong(Int)
    case biometricDenied(String)

    public var errorDescription: String? {
        switch self {
        case .keychainFailure(let status):
            return "macOS 钥匙串错误 (OSStatus \(status))"
        case .masterKeyMissing:
            return "macOS 钥匙串中未找到主密钥（已拒绝自动新建，以免破坏历史密文）"
        case .vaultLocked:
            return "密钥库已锁定（锁屏/休眠期间禁止解密与加载密钥）"
        case .encryptionFailed:
            return "AES-256-GCM 加密失败"
        case .decryptionFailed:
            return "AES-256-GCM 解密校验失败（密钥不匹配或密文/AAD 已被篡改）"
        case .integrityViolation(let msg):
            return "数据库完整性校验失败：\(msg)"
        case .insecurePath(let path):
            return "安全路径权限/类型校验失败（拒绝符号链接或越权目录）：\(path)"
        case .socketPathTooLong(let len):
            return "Unix socket 路径字节数超限 (\(len) > 103)"
        case .biometricDenied(let reason):
            return "身份认证未通过：\(reason)"
        }
    }
}

public enum KeychainBackendMode: String, Sendable {
    case dataProtection = "Data Protection Keychain"
    case loginFileKeychain = "Login Keychain (Local Ad-hoc)"
}

/// Manages a 256-bit master key in macOS Keychain, AES-256-GCM field encryption, and HKDF-derived
/// HMAC-SHA256 integrity keys for host fingerprints.
/// - Decryption NEVER auto-creates a new master key on `errSecItemNotFound` (prevents silent key mismatch).
/// - Prefers Data Protection Keychain (`kSecUseDataProtectionKeychain: true`, `ThisDeviceOnly`, non-syncable),
///   gracefully falling back to non-syncable Login Keychain only on `errSecMissingEntitlement (-34018)` in local ad-hoc builds.
/// - Supports `clearCachedKey()` on screen lock / sleep so cached keys do not linger unnecessarily.
public final class VaultCrypto: @unchecked Sendable {
    public static let shared = VaultCrypto()

    private let lock = NSLock()
    private let service = "com.uplayyou.glassmonitor.vault"
    private let account = "master-key-v1"
    private var cachedKey: SymmetricKey?
    private var activeBackend: KeychainBackendMode = .dataProtection
    private var lockedForSession: Bool = false

    private init() {}

    public var currentBackendMode: KeychainBackendMode {
        lock.withLock { activeBackend }
    }

    public var isVaultLocked: Bool {
        lock.withLock { lockedForSession }
    }

    /// Lock the vault (screen lock / sleep): purges cached master key and blocks any in-flight decryption until unlocked.
    public func lockVault() {
        lock.withLock {
            lockedForSession = true
            cachedKey = nil
        }
    }

    public func unlockVault() {
        lock.withLock {
            lockedForSession = false
        }
    }

    public func clearCachedKey() {
        lock.withLock {
            cachedKey = nil
        }
    }

    public func seal(_ plaintext: Data, associatedData aad: Data, allowCreateMasterKey: Bool) throws -> Data {
        let key = try loadMasterKey(allowCreate: allowCreateMasterKey)
        let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        guard let combined = sealed.combined else {
            throw VaultSecurityError.encryptionFailed
        }
        return combined
    }

    /// Strictly opens ciphertext using an EXISTING master key (never creates a new master key).
    public func open(_ combined: Data, associatedData aad: Data) throws -> Data {
        let key = try loadMasterKey(allowCreate: false)
        let box = try AES.GCM.SealedBox(combined: combined)
        do {
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw VaultSecurityError.decryptionFailed
        }
    }

    /// Compute HKDF-derived HMAC-SHA256 tag for metadata integrity (e.g., host_fingerprints rows).
    public func computeIntegrityMAC(
        for message: Data,
        contextInfo: String,
        allowCreateMasterKey: Bool
    ) throws -> Data {
        let master = try loadMasterKey(allowCreate: allowCreateMasterKey)
        let macKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master,
            salt: Data("glassmonitor-hkdf-v1".utf8),
            info: Data(contextInfo.utf8),
            outputByteCount: 32
        )
        let code = HMAC<SHA256>.authenticationCode(for: message, using: macKey)
        return Data(code)
    }

    public func verifyIntegrityMAC(_ mac: Data, for message: Data, contextInfo: String) throws -> Bool {
        let master = try loadMasterKey(allowCreate: false)
        let macKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master,
            salt: Data("glassmonitor-hkdf-v1".utf8),
            info: Data(contextInfo.utf8),
            outputByteCount: 32
        )
        return HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: message, using: macKey)
    }

    /// Best-effort memory zeroing for mutable Data buffers.
    public static func zeroMemory(_ data: inout Data) {
        data.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            _ = memset_s(base, rawBuf.count, 0, rawBuf.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    /// Compute OpenSSH-compatible `SHA256:<base64_no_pad>` fingerprint from a public key line.
    public static func sshFingerprintSHA256(publicKeyLine: String) -> String? {
        let parts = publicKeyLine.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2, let rawKey = Data(base64Encoded: String(parts[1])) else {
            return nil
        }
        let digest = SHA256.hash(data: rawKey)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }

    public static func shortHexHash(_ input: String, bytes: Int = 6) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.prefix(max(4, min(bytes, 32))).map { String(format: "%02x", $0) }.joined()
    }

    private func loadMasterKey(allowCreate: Bool) throws -> SymmetricKey {
        try lock.withLock {
            if lockedForSession {
                throw VaultSecurityError.vaultLocked
            }
            if let cached = cachedKey {
                return cached
            }

            // 1) Try Data Protection Keychain first
            let dpResult = readKeychainSecret(useDataProtection: true)
            switch dpResult {
            case .found(var secret):
                defer { Self.zeroMemory(&secret) }
                let key = SymmetricKey(data: secret)
                cachedKey = key
                activeBackend = .dataProtection
                return key
            case .notFound:
                // Check Login Keychain strictly before ever creating a new key (R-08: fail closed on read error!)
                let legacyRes = readKeychainSecret(useDataProtection: false)
                switch legacyRes {
                case .found(var secret):
                    defer { Self.zeroMemory(&secret) }
                    let key = SymmetricKey(data: secret)
                    cachedKey = key
                    activeBackend = .loginFileKeychain
                    return key
                case .notFound:
                    guard allowCreate else { throw VaultSecurityError.masterKeyMissing }
                    return try createAndStoreMasterKeyLocked(preferDataProtection: true)
                case .missingEntitlement:
                    throw VaultSecurityError.keychainFailure(errSecMissingEntitlement)
                case .failure(let status):
                    throw VaultSecurityError.keychainFailure(status)
                }
            case .missingEntitlement:
                let legacyRes = readKeychainSecret(useDataProtection: false)
                switch legacyRes {
                case .found(var secret):
                    defer { Self.zeroMemory(&secret) }
                    let key = SymmetricKey(data: secret)
                    cachedKey = key
                    activeBackend = .loginFileKeychain
                    return key
                case .notFound:
                    guard allowCreate else { throw VaultSecurityError.masterKeyMissing }
                    return try createAndStoreMasterKeyLocked(preferDataProtection: false)
                case .missingEntitlement:
                    throw VaultSecurityError.keychainFailure(errSecMissingEntitlement)
                case .failure(let status):
                    throw VaultSecurityError.keychainFailure(status)
                }
            case .failure(let status):
                throw VaultSecurityError.keychainFailure(status)
            }
        }
    }

    private func createAndStoreMasterKeyLocked(preferDataProtection: Bool) throws -> SymmetricKey {
        let newKey = SymmetricKey(size: .bits256)
        var raw = newKey.withUnsafeBytes { Data($0) }
        defer { Self.zeroMemory(&raw) }

        if preferDataProtection {
            let status = storeKeychainSecret(raw, useDataProtection: true)
            if status == errSecSuccess {
                cachedKey = newKey
                activeBackend = .dataProtection
                return newKey
            } else if status == errSecDuplicateItem {
                if case .found(var existing) = readKeychainSecret(useDataProtection: true) {
                    defer { Self.zeroMemory(&existing) }
                    let key = SymmetricKey(data: existing)
                    cachedKey = key
                    activeBackend = .dataProtection
                    return key
                }
            } else if status != errSecMissingEntitlement {
                throw VaultSecurityError.keychainFailure(status)
            }
        }

        let fallbackStatus = storeKeychainSecret(raw, useDataProtection: false)
        if fallbackStatus == errSecSuccess {
            cachedKey = newKey
            activeBackend = .loginFileKeychain
            return newKey
        } else if fallbackStatus == errSecDuplicateItem {
            if case .found(var existing) = readKeychainSecret(useDataProtection: false) {
                defer { Self.zeroMemory(&existing) }
                let key = SymmetricKey(data: existing)
                cachedKey = key
                activeBackend = .loginFileKeychain
                return key
            }
        }
        throw VaultSecurityError.keychainFailure(fallbackStatus)
    }

    private enum KeychainReadOutcome {
        case found(Data)
        case notFound
        case missingEntitlement
        case failure(OSStatus)
    }

    private func readKeychainSecret(useDataProtection: Bool) -> KeychainReadOutcome {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if useDataProtection {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return .notFound }
        if status == errSecMissingEntitlement { return .missingEntitlement }
        guard status == errSecSuccess, let data = item as? Data, data.count == 32 else {
            return .failure(status)
        }
        return .found(data)
    }

    private func storeKeychainSecret(_ secret: Data, useDataProtection: Bool) -> OSStatus {
        var attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: "Glass Monitor Encrypted Vault Master Key",
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecValueData as String: secret,
        ]
        if useDataProtection {
            attrs[kSecUseDataProtectionKeychain as String] = true
        }
        return SecItemAdd(attrs as CFDictionary, nil)
    }
}

@_silgen_name("proc_pidpath")
private func gm_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer?, _ buffersize: UInt32) -> Int32

/// FD-anchored (`O_NOFOLLOW` + `fstat` + `fchmod`) secure filesystem helpers with short per-instance
/// runtime socket directories guaranteed to fit well inside macOS's 104-byte `sockaddr_un.sun_path` limit,
/// paired with `flock`-backed instance liveness tracking and automatic orphan `ssh-agent` / `gm-*` reaping.
public enum SecureFS {
    private static let lock = NSLock()
    private static var instanceLockFD: Int32 = -1
    private static var appSingletonLockFD: Int32 = -1

    /// Per-instance random short directory (`<per-user-TMPDIR>/gm-<8hex>`, capped at 68 UTF-8 bytes)
    /// guaranteed to fit inside macOS's 104-byte `sockaddr_un.sun_path` limit for the private `ssh-agent` socket.
    public static let instanceRuntimeDirectory: URL = {
        let token = VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 4)
        let dirName = "gm-\(token)"
        let tmpBase = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let candidate = tmpBase.appendingPathComponent(dirName, isDirectory: true)
        if candidate.path.utf8.count <= 68 {
            return candidate
        }
        return URL(fileURLWithPath: "/tmp/gm-\(getuid())-\(token)", isDirectory: true)
    }()

    public static var appSupportDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Application Support", isDirectory: true)
            .appendingPathComponent("GlassMonitor", isDirectory: true)
    }

    public static var agentRuntimeDirectory: URL {
        instanceRuntimeDirectory.appendingPathComponent("a", isDirectory: true)
    }

    /// Acquire a non-inheritable (`O_CLOEXEC`) exclusive `flock` on `~/Library/Application Support/GlassMonitor/app-instance.lock`
    /// to prevent duplicate GUI instances from launching simultaneously.
    @discardableResult
    public static func acquireSingleAppInstanceLock() -> Bool {
        lock.withLock {
            if appSingletonLockFD >= 0 { return true }
            try? ensurePrivateDirectory(appSupportDirectory, excludeFromBackup: true)
            let lockURL = appSupportDirectory.appendingPathComponent("app-instance.lock")
            let fd = open(lockURL.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { return true }
            _ = fchmod(fd, 0o600)
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                let pidLine = "\(getpid())\n"
                _ = ftruncate(fd, 0)
                _ = lseek(fd, 0, SEEK_SET)
                _ = pidLine.withCString { Darwin.write(fd, $0, strlen($0)) }
                appSingletonLockFD = fd
                return true
            }
            close(fd)
            return false
        }
    }

    /// Acquire a non-inheritable (`O_CLOEXEC`) exclusive `flock` inside `instanceRuntimeDirectory`
    /// so future launches can unambiguously detect crashed / `SIGKILL`'d runtime directories without PID-reuse hazards.
    public static func acquireInstanceRuntimeLock() {
        lock.withLock {
            if instanceLockFD >= 0 { return }
            guard (try? ensurePrivateDirectory(instanceRuntimeDirectory, excludeFromBackup: true)) != nil else {
                return
            }
            let lockURL = instanceRuntimeDirectory.appendingPathComponent("instance.lock")
            let fd = open(lockURL.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { return }
            _ = fchmod(fd, 0o600)
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                let pidLine = "\(getpid())\n"
                _ = ftruncate(fd, 0)
                _ = lseek(fd, 0, SEEK_SET)
                _ = pidLine.withCString { Darwin.write(fd, $0, strlen($0)) }
                instanceLockFD = fd
            } else {
                close(fd)
            }
        }
    }

    /// Self-healing startup reaper:
    /// 1) Terminates any orphaned `/usr/bin/ssh-agent -D -a .../gm-<8hex>/...` processes left behind by prior `SIGTERM`/`SIGKILL`/crashes.
    /// 2) Gracefully exits any stale `ControlMaster` sockets and removes dead `gm-<8hex>` runtime directories.
    /// Never touches system `ssh-agent -l`, external agents (e.g. Glass Vault), or any live `gm-*` instance holding `instance.lock`.
    public static func reapStaleRuntimeArtifacts() {
        let myUID = getuid()
        let myPID = getpid()
        let currentDirPath = instanceRuntimeDirectory.standardizedFileURL.path

        var candidateRoots: [(base: URL, prefix: String)] = [
            (URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true), "gm-"),
            (URL(fileURLWithPath: "/tmp", isDirectory: true), "gm-\(myUID)-"),
        ]
        if candidateRoots[0].base.standardizedFileURL.path == candidateRoots[1].base.standardizedFileURL.path {
            candidateRoots.removeLast()
        }

        // 1) Inspect running ssh-agent processes via /bin/ps (works even for CS_PLATFORM_BINARY /usr/bin/ssh-agent)
        var liveAgentDirs: Set<String> = [currentDirPath]
        let psOut = BoundedProcessRunner.runSync(
            executable: "/bin/ps",
            arguments: ["-axo", "pid=,ppid=,uid=,command="],
            env: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 2.5,
            maxStdoutBytes: 524_288,
            maxStderrBytes: 16_384
        )
        if psOut.exitCode == 0 {
            for rawLine in psOut.stdout.components(separatedBy: .newlines) {
                let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty, trimmed.contains("/usr/bin/ssh-agent") else { continue }
                let cols = trimmed.split(maxSplits: 3, omittingEmptySubsequences: true, whereSeparator: { $0 == " " || $0 == "\t" })
                guard cols.count == 4,
                      let pid = pid_t(cols[0]), pid > 1, pid != myPID,
                      let ppid = pid_t(cols[1]),
                      let uid = uid_t(cols[2]), uid == myUID else { continue }
                let cmd = String(cols[3])
                guard let gmDir = extractManagedRuntimeDir(fromAgentCommand: cmd, roots: candidateRoots) else {
                    continue
                }
                if gmDir == currentDirPath {
                    continue
                }
                let parentAlive = (ppid > 1) && (Darwin.kill(ppid, 0) == 0 || errno == EPERM)
                let dirLockedByLiveOwner = isRuntimeDirectoryLockedByLiveOwner(URL(fileURLWithPath: gmDir))
                if !parentAlive && !dirLockedByLiveOwner {
                    terminateVerifiedSSHAgent(pid: pid)
                } else {
                    liveAgentDirs.insert(gmDir)
                }
            }
        }

        // 2) Sweep stale `gm-<8hex>` runtime directories in NSTemporaryDirectory() and /tmp
        let fm = FileManager.default
        for root in candidateRoots {
            guard let entries = try? fm.contentsOfDirectory(at: root.base, includingPropertiesForKeys: nil) else {
                continue
            }
            for entry in entries where isManagedRuntimeDirName(entry.lastPathComponent, prefix: root.prefix) {
                let stdPath = entry.standardizedFileURL.path
                if stdPath == currentDirPath || liveAgentDirs.contains(stdPath) {
                    continue
                }
                var st = stat()
                guard lstat(entry.path, &st) == 0,
                      (st.st_mode & S_IFMT) == S_IFDIR,
                      st.st_uid == myUID else {
                    continue
                }
                if isRuntimeDirectoryLockedByLiveOwner(entry) {
                    continue
                }

                let pidFile = entry.appendingPathComponent("a/agent.pid")
                if let pidText = try? String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
                   let pid = pid_t(pidText), pid > 1, pid != myPID {
                    terminateVerifiedSSHAgent(pid: pid)
                }

                let ctlDir = entry.appendingPathComponent("c", isDirectory: true)
                if let socks = try? fm.contentsOfDirectory(at: ctlDir, includingPropertiesForKeys: nil) {
                    for sock in socks where verifyPrivateSocket(sock.path) {
                        _ = BoundedProcessRunner.runSync(
                            executable: "/usr/bin/ssh",
                            arguments: ["-F", "/dev/null", "-S", sock.path, "-O", "exit", "--", "placeholder"],
                            env: ["PATH": "/usr/bin:/bin"],
                            timeoutSeconds: 1.5,
                            maxStdoutBytes: 4096,
                            maxStderrBytes: 4096
                        )
                        try? fm.removeItem(at: sock)
                    }
                }

                try? fm.removeItem(at: entry)
            }
        }
    }

    private static func isManagedRuntimeDirName(_ name: String, prefix: String) -> Bool {
        guard name.hasPrefix(prefix) else { return false }
        let suffix = name.dropFirst(prefix.count)
        return suffix.count == 8 && suffix.allSatisfy { $0.isASCII && $0.isHexDigit }
    }

    private static func extractManagedRuntimeDir(
        fromAgentCommand cmd: String,
        roots: [(base: URL, prefix: String)]
    ) -> String? {
        let tokens = cmd.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let first = tokens.first, first == "/usr/bin/ssh-agent",
              tokens.contains("-D"),
              let aIdx = tokens.firstIndex(of: "-a"),
              aIdx + 1 < tokens.count else {
            return nil
        }
        let sockPath = URL(fileURLWithPath: tokens[aIdx + 1]).standardizedFileURL.path
        for root in roots {
            let rootBase = root.base.standardizedFileURL.path
            guard sockPath.hasPrefix(rootBase + "/") else { continue }
            let rest = sockPath.dropFirst(rootBase.count + 1)
            if let slash = rest.firstIndex(of: "/") {
                let dirName = String(rest[..<slash])
                if isManagedRuntimeDirName(dirName, prefix: root.prefix) {
                    return root.base.appendingPathComponent(dirName, isDirectory: true).standardizedFileURL.path
                }
            }
        }
        return nil
    }

    private static func isRuntimeDirectoryLockedByLiveOwner(_ dirURL: URL) -> Bool {
        let lockPath = dirURL.appendingPathComponent("instance.lock").path
        let fd = open(lockPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 {
            _ = flock(fd, LOCK_UN)
            return false
        }
        return errno == EWOULDBLOCK || errno == EAGAIN
    }

    private static func terminateVerifiedSSHAgent(pid: pid_t) {
        guard pid > 1 else { return }
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = gm_proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        if pathLen > 0 {
            let execPath = String(cString: pathBuf)
            guard execPath == "/usr/bin/ssh-agent" else { return }
        }
        guard Darwin.kill(pid, SIGTERM) == 0 else { return }
        let deadline = Date().addingTimeInterval(0.25)
        while Darwin.kill(pid, 0) == 0 && Date() < deadline {
            usleep(15_000)
        }
        if Darwin.kill(pid, 0) == 0 {
            _ = Darwin.kill(pid, SIGKILL)
        }
    }

    /// Ensure directory exists, is NOT a symlink, is owned by current UID, has mode `0700` via `fchmod`,
    /// and is excluded from Time Machine / iCloud backups.
    public static func ensurePrivateDirectory(_ url: URL, excludeFromBackup: Bool = true) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) {
            try fm.createDirectory(
                at: url,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else {
            throw VaultSecurityError.insecurePath(url.path)
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid() else {
            throw VaultSecurityError.insecurePath(url.path)
        }
        guard fchmod(fd, 0o700) == 0 else {
            throw VaultSecurityError.insecurePath(url.path)
        }
        if excludeFromBackup {
            var mutableURL = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try mutableURL.setResourceValues(values)
        }
    }

    /// Atomically write data to a file with `0600` (or custom) permissions via `O_NOFOLLOW` + `fchmod`, excluding from backup.
    public static func writePrivateFile(_ data: Data, to url: URL, mode: mode_t = 0o600, excludeFromBackup: Bool = true) throws {
        let parent = url.deletingLastPathComponent()
        try ensurePrivateDirectory(parent, excludeFromBackup: excludeFromBackup)
        let tmpName = ".tmp-\(UUID().uuidString.prefix(8))"
        let tmpURL = parent.appendingPathComponent(tmpName)

        let fd = open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else {
            throw VaultSecurityError.insecurePath(tmpURL.path)
        }
        var writeOK = false
        defer {
            close(fd)
            if !writeOK { unlink(tmpURL.path) }
        }
        guard fchmod(fd, mode) == 0 else {
            throw VaultSecurityError.insecurePath(tmpURL.path)
        }
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var remaining = rawBuf.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.write(fd, base.advanced(by: offset), remaining)
                if written <= 0 {
                    throw VaultSecurityError.insecurePath(tmpURL.path)
                }
                offset += written
                remaining -= written
            }
        }
        _ = fsync(fd)
        guard rename(tmpURL.path, url.path) == 0 else {
            throw VaultSecurityError.insecurePath(url.path)
        }
        writeOK = true
        try protectExistingRegularFile(url, mode: mode, excludeFromBackup: excludeFromBackup)
    }

    /// Best-effort zero-overwrite (`O_NOFOLLOW` + `fsync`) and unlink for ephemeral key/passphrase files.
    public static func secureDeleteFile(_ url: URL) {
        let path = url.path
        let fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            var st = stat()
            if fstat(fd, &st) == 0,
               (st.st_mode & S_IFMT) == S_IFREG,
               st.st_uid == getuid(),
               st.st_size > 0,
               st.st_size <= 1_048_576 {
                let zeros = [UInt8](repeating: 0, count: min(Int(st.st_size), 4096))
                var remaining = Int(st.st_size)
                _ = lseek(fd, 0, SEEK_SET)
                while remaining > 0 {
                    let chunk = min(remaining, zeros.count)
                    let written = zeros.withUnsafeBytes { raw in
                        Darwin.write(fd, raw.baseAddress, chunk)
                    }
                    if written <= 0 { break }
                    remaining -= written
                }
                _ = fsync(fd)
            }
            close(fd)
        }
        unlink(path)
    }

    /// Verify existing regular file (non-symlink, owned by current UID) and enforce `0600` (or custom) via `fchmod`.
    public static func protectExistingRegularFile(_ url: URL, mode: mode_t = 0o600, excludeFromBackup: Bool = true) throws {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            throw VaultSecurityError.insecurePath(url.path)
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == getuid(),
              fchmod(fd, mode) == 0 else {
            throw VaultSecurityError.insecurePath(url.path)
        }
        if excludeFromBackup {
            var mutableURL = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? mutableURL.setResourceValues(values)
        }
    }

    /// Verify an existing Unix domain socket (non-symlink, `S_IFSOCK`, owned by current UID, no group/other bits).
    public static func verifyPrivateSocket(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        let isSock = (st.st_mode & S_IFMT) == S_IFSOCK
        let isOwner = st.st_uid == getuid()
        let isPrivate = (st.st_mode & 0o077) == 0
        return isSock && isOwner && isPrivate
    }

    /// Verify a socket path (+ optional OpenSSH temporary suffix) fits macOS's 104-byte `sun_path` buffer.
    public static func validateSocketPathLength(_ path: String, reserveTempSuffixBytes: Int = 0) throws {
        let total = path.utf8.count + reserveTempSuffixBytes
        guard total <= 103 else {
            throw VaultSecurityError.socketPathTooLong(total)
        }
    }

    public static func cleanupInstanceRuntimeDirectory() {
        try? FileManager.default.removeItem(at: instanceRuntimeDirectory)
        lock.withLock {
            if instanceLockFD >= 0 {
                _ = flock(instanceLockFD, LOCK_UN)
                close(instanceLockFD)
                instanceLockFD = -1
            }
            if appSingletonLockFD >= 0 {
                _ = flock(appSingletonLockFD, LOCK_UN)
                close(appSingletonLockFD)
                appSingletonLockFD = -1
            }
        }
    }
}

/// Touch ID / macOS Login Password authentication gate supporting explicit cancellation via `LAContext.invalidate()`.
public enum BiometricGate {
    public static func authenticate(context: LAContext, reason: String) async throws {
        var err: NSError?
        let policy: LAPolicy = .deviceOwnerAuthentication
        guard context.canEvaluatePolicy(policy, error: &err) else {
            throw VaultSecurityError.biometricDenied(err?.localizedDescription ?? "系统认证不可用")
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(policy, localizedReason: reason) { ok, authErr in
                if ok {
                    cont.resume(returning: ())
                } else {
                    cont.resume(throwing: VaultSecurityError.biometricDenied(authErr?.localizedDescription ?? "已取消"))
                }
            }
        }
    }
}
