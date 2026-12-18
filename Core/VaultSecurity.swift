import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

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

/// FD-anchored (`O_NOFOLLOW` + `fstat` + `fchmod`) secure filesystem helpers with short per-instance
/// runtime socket directories guaranteed to fit well inside macOS's 104-byte `sockaddr_un.sun_path` limit.
public enum SecureFS {
    /// Per-instance random short directory (`<per-user-TMPDIR>/gm-<8hex>`, capped at 68 UTF-8 bytes)
    /// so ControlMaster path `<dir>/c/c-<12hex>` + 17-byte OpenSSH temp suffix <= 102 bytes (within macOS 104-byte `sun_path`).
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

    public static var controlSocketDirectory: URL {
        instanceRuntimeDirectory.appendingPathComponent("c", isDirectory: true)
    }

    public static var agentRuntimeDirectory: URL {
        instanceRuntimeDirectory.appendingPathComponent("a", isDirectory: true)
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
