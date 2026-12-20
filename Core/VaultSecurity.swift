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
    case secureEnclaveUnavailable
    case secureEnclaveFailure(String)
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
        case .secureEnclaveUnavailable:
            return "当前设备不支持 Apple Silicon 安全隔区 (Secure Enclave)，请切换至仓库 classic 普通版分支"
        case .secureEnclaveFailure(let msg):
            return "安全隔区 (Secure Enclave) 硬件密钥操作失败：\(msg)"
        case .masterKeyMissing:
            return "未找到安全隔区主密钥信封（已拒绝自动新建，以免破坏历史密文）"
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
    case secureEnclavePQ = "Secure Enclave (ML-KEM-1024 + P-256)"
    case secureEnclaveP256 = "Secure Enclave (P-256)"
}

/// Hardware Secure Enclave ECDSA P-384 (`unlockedDevice`) non-exportable signing key manager:
/// - Private keys are generated inside Apple Silicon Secure Enclave (`kSecAttrTokenIDSecureEnclave`, 384-bit)
///   with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + `.privateKeyUsage` (no Touch ID prompts while unlocked,
///   physically locked at chip level when screen locks, and zero private key bytes ever leave the Secure Enclave).
public enum HardwareSEP384 {
    public static let payloadPrefix = Data("GM-SE-P384-TOID-V1:".utf8)
    private static let tokenOIDKey = "toid" as CFString

    public static var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    public static func makeUnlockedDeviceAccessControl() throws -> SecAccessControl {
        var cfErr: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &cfErr
        ) else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "SecAccessControlCreateWithFlags failed"
            throw VaultSecurityError.secureEnclaveFailure(desc)
        }
        return ac
    }

    public static func parseTokenOID(from payload: Data) -> Data? {
        guard payload.count > payloadPrefix.count,
              payload.prefix(payloadPrefix.count) == payloadPrefix else {
            return nil
        }
        return Data(payload.dropFirst(payloadPrefix.count))
    }

    public static func generateUnlockedDeviceKey() throws -> (toidPayload: Data, x963PublicKey: Data) {
        guard isAvailable else {
            throw VaultSecurityError.secureEnclaveUnavailable
        }
        let ac = try makeUnlockedDeviceAccessControl()
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 384,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: false,
                kSecAttrAccessControl: ac,
            ],
        ]
        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr) else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "SecKeyCreateRandomKey P-384 failed"
            throw VaultSecurityError.secureEnclaveFailure(desc)
        }
        let keyAttrs = try verifyHardwareAttributes(secKey)
        guard let toid = keyAttrs[tokenOIDKey] as? Data, !toid.isEmpty else {
            throw VaultSecurityError.secureEnclaveFailure("安全隔区未返回有效 P-384 token OID")
        }
        guard let pubRef = SecKeyCopyPublicKey(secKey),
              let x963 = SecKeyCopyExternalRepresentation(pubRef, &cfErr) as Data?,
              x963.count == 97 else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "SecKeyCopyPublicKey P-384 failed"
            throw VaultSecurityError.secureEnclaveFailure(desc)
        }
        let pubCK = try P384.Signing.PublicKey(x963Representation: x963)
        let challenge = Data("gm-se-p384-selftest".utf8)
        let rawRS = try signRawRS(data: challenge, toid: toid, expectedX963PublicKey: x963)
        let sigCK = try P384.Signing.ECDSASignature(rawRepresentation: rawRS)
        guard pubCK.isValidSignature(sigCK, for: challenge) else {
            throw VaultSecurityError.secureEnclaveFailure("安全隔区 P-384 自检签名校验未通过")
        }
        var payload = Data()
        payload.reserveCapacity(payloadPrefix.count + toid.count)
        payload.append(payloadPrefix)
        payload.append(toid)
        return (payload, x963)
    }

    public static func signRawRS(data: Data, toid: Data, expectedX963PublicKey: Data) throws -> Data {
        guard isAvailable else {
            throw VaultSecurityError.secureEnclaveUnavailable
        }
        let restoreAttrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 384,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            tokenOIDKey: toid,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(Data() as CFData, restoreAttrs as CFDictionary, &cfErr) else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData P-384 failed"
            throw VaultSecurityError.secureEnclaveFailure(desc)
        }
        _ = try verifyHardwareAttributes(secKey)
        guard let pubRef = SecKeyCopyPublicKey(secKey),
              let restoredPub = SecKeyCopyExternalRepresentation(pubRef, &cfErr) as Data?,
              gmConstantTimeEqual(restoredPub, expectedX963PublicKey) else {
            throw VaultSecurityError.secureEnclaveFailure("安全隔区恢复公钥与数据库记录不匹配")
        }
        guard let derSig = SecKeyCreateSignature(secKey, .ecdsaSignatureMessageX962SHA384, data as CFData, &cfErr) as Data? else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "SecKeyCreateSignature P-384 failed"
            throw VaultSecurityError.secureEnclaveFailure(desc)
        }
        let parsed = try P384.Signing.ECDSASignature(derRepresentation: derSig)
        return parsed.rawRepresentation
    }

    @discardableResult
    private static func verifyHardwareAttributes(_ secKey: SecKey) throws -> [CFString: Any] {
        guard let attrs = SecKeyCopyAttributes(secKey) as? [CFString: Any] else {
            throw VaultSecurityError.secureEnclaveFailure("无法读取 SecKey 属性")
        }
        let tokenID = attrs[kSecAttrTokenID] as? String
        let keyType = attrs[kSecAttrKeyType] as? String
        let bits = (attrs[kSecAttrKeySizeInBits] as? NSNumber)?.intValue
        guard tokenID == (kSecAttrTokenIDSecureEnclave as String),
              keyType == (kSecAttrKeyTypeECSECPrimeRandom as String),
              bits == 384 else {
            throw VaultSecurityError.secureEnclaveFailure("拒绝非安全隔区硬件 P-384 密钥")
        }
        return attrs
    }
}

/// Manages a 256-bit SQLite master key sealed directly by Apple Silicon Secure Enclave (`ML-KEM-1024 + P-256`
/// on macOS 26+, `P-256` on macOS 14–15, `unlockedDevice`) in `~/Library/Application Support/GlassMonitor/master-key.se`,
/// providing AES-256-GCM field encryption for SE Token OIDs and HKDF-derived HMAC-SHA256 integrity keys for host fingerprints.
public final class VaultCrypto: @unchecked Sendable {
    public static let shared = VaultCrypto()

    private let lock = NSLock()
    private var cachedKey: SymmetricKey?
    private var activeBackend: KeychainBackendMode = {
        if #available(macOS 26.0, *) { return .secureEnclavePQ }
        return .secureEnclaveP256
    }()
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

    private static let seMagicPQ = Data("GMSEPQ01".utf8)
    private static let seMagicClassical = Data("GMSECL01".utf8)

    private var masterKeyEnvelopeURL: URL {
        SecureFS.appSupportDirectory.appendingPathComponent("master-key.se")
    }

    private func loadMasterKey(allowCreate: Bool) throws -> SymmetricKey {
        try lock.withLock {
            if lockedForSession {
                throw VaultSecurityError.vaultLocked
            }
            if let cached = cachedKey {
                return cached
            }
            guard SecureEnclave.isAvailable else {
                throw VaultSecurityError.secureEnclaveUnavailable
            }

            if FileManager.default.fileExists(atPath: masterKeyEnvelopeURL.path) {
                var (raw, mode) = try unsealMasterKeyFromSEEnvelope(at: masterKeyEnvelopeURL)
                defer { Self.zeroMemory(&raw) }
                let key = SymmetricKey(data: raw)
                cachedKey = key
                activeBackend = mode
                return key
            }

            guard allowCreate else {
                throw VaultSecurityError.masterKeyMissing
            }
            let newKey = SymmetricKey(size: .bits256)
            var raw = newKey.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&raw) }
            let mode = try sealMasterKeyToSEEnvelope(raw, to: masterKeyEnvelopeURL)
            var (verified, _) = try unsealMasterKeyFromSEEnvelope(at: masterKeyEnvelopeURL)
            defer { Self.zeroMemory(&verified) }
            guard gmConstantTimeEqual(verified, raw) else {
                try? FileManager.default.removeItem(at: masterKeyEnvelopeURL)
                throw VaultSecurityError.secureEnclaveFailure("新建安全隔区主密钥回读核验失败")
            }
            cachedKey = newKey
            activeBackend = mode
            return newKey
        }
    }

    private func sealMasterKeyToSEEnvelope(_ secret: Data, to url: URL) throws -> KeychainBackendMode {
        guard secret.count == 32 else {
            throw VaultSecurityError.encryptionFailed
        }
        let ac = try HardwareSEP384.makeUnlockedDeviceAccessControl()
        try SecureFS.ensurePrivateDirectory(SecureFS.appSupportDirectory, excludeFromBackup: true)

        if #available(macOS 26.0, *) {
            let kemKey = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: ac)
            let p256Key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
            let kemRes = try kemKey.publicKey.encapsulate()
            var kemSS = kemRes.sharedSecret.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&kemSS) }

            let eph = P256.KeyAgreement.PrivateKey()
            let ephPub = eph.publicKey.x963Representation
            let ecdh = try eph.sharedSecretFromKeyAgreement(with: p256Key.publicKey)
            var ecdhSS = ecdh.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&ecdhSS) }

            var ikm = Data()
            ikm.append(kemSS)
            ikm.append(ecdhSS)
            ikm.append(kemRes.encapsulated)
            ikm.append(ephPub)
            defer { Self.zeroMemory(&ikm) }

            let wrapKey = HKDF<SHA384>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: ikm),
                salt: Data("glassmonitor-se-pq-wrap-v1".utf8),
                info: Data("master-key-v1".utf8),
                outputByteCount: 32
            )
            guard let sealed = try AES.GCM.seal(secret, using: wrapKey, authenticating: Self.seMagicPQ).combined else {
                throw VaultSecurityError.encryptionFailed
            }
            let blob = Self.packChunks(magic: Self.seMagicPQ, chunks: [
                kemKey.dataRepresentation,
                p256Key.dataRepresentation,
                kemRes.encapsulated,
                ephPub,
                sealed,
            ])
            try SecureFS.writePrivateFile(blob, to: url, mode: 0o600, excludeFromBackup: true)
            return .secureEnclavePQ
        } else {
            let p256Key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
            let eph = P256.KeyAgreement.PrivateKey()
            let ephPub = eph.publicKey.x963Representation
            let ecdh = try eph.sharedSecretFromKeyAgreement(with: p256Key.publicKey)
            var ecdhSS = ecdh.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&ecdhSS) }

            var ikm = Data()
            ikm.append(ecdhSS)
            ikm.append(ephPub)
            defer { Self.zeroMemory(&ikm) }

            let wrapKey = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: ikm),
                salt: Data("glassmonitor-se-p256-wrap-v1".utf8),
                info: Data("master-key-v1".utf8),
                outputByteCount: 32
            )
            guard let sealed = try AES.GCM.seal(secret, using: wrapKey, authenticating: Self.seMagicClassical).combined else {
                throw VaultSecurityError.encryptionFailed
            }
            let blob = Self.packChunks(magic: Self.seMagicClassical, chunks: [
                p256Key.dataRepresentation,
                ephPub,
                sealed,
            ])
            try SecureFS.writePrivateFile(blob, to: url, mode: 0o600, excludeFromBackup: true)
            return .secureEnclaveP256
        }
    }

    private func unsealMasterKeyFromSEEnvelope(at url: URL) throws -> (Data, KeychainBackendMode) {
        try SecureFS.protectExistingRegularFile(url, mode: 0o600, excludeFromBackup: true)
        let data = try Data(contentsOf: url)
        guard data.count >= 16, data.count <= 65_536 else {
            throw VaultSecurityError.secureEnclaveFailure("安全隔区主密钥信封尺寸异常")
        }
        let magic = Data(data.prefix(8))
        let chunks = try Self.unpackChunks(from: Data(data.dropFirst(8)))

        if magic == Self.seMagicPQ {
            guard #available(macOS 26.0, *), chunks.count == 5 else {
                throw VaultSecurityError.secureEnclaveFailure("安全隔区 PQ 主密钥信封格式或系统版本不兼容")
            }
            let kemKey = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: chunks[0])
            let p256Key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: chunks[1])
            let kemEnc = chunks[2]
            let ephPubData = chunks[3]
            let sealedData = chunks[4]

            let kemSecret = try kemKey.decapsulate(kemEnc)
            var kemSS = kemSecret.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&kemSS) }

            let ephPub = try P256.KeyAgreement.PublicKey(x963Representation: ephPubData)
            let ecdhSecret = try p256Key.sharedSecretFromKeyAgreement(with: ephPub)
            var ecdhSS = ecdhSecret.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&ecdhSS) }

            var ikm = Data()
            ikm.append(kemSS)
            ikm.append(ecdhSS)
            ikm.append(kemEnc)
            ikm.append(ephPubData)
            defer { Self.zeroMemory(&ikm) }

            let wrapKey = HKDF<SHA384>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: ikm),
                salt: Data("glassmonitor-se-pq-wrap-v1".utf8),
                info: Data("master-key-v1".utf8),
                outputByteCount: 32
            )
            let box = try AES.GCM.SealedBox(combined: sealedData)
            let secret = try AES.GCM.open(box, using: wrapKey, authenticating: Self.seMagicPQ)
            guard secret.count == 32 else { throw VaultSecurityError.decryptionFailed }
            return (secret, .secureEnclavePQ)
        } else if magic == Self.seMagicClassical {
            guard chunks.count == 3 else {
                throw VaultSecurityError.secureEnclaveFailure("安全隔区 P-256 主密钥信封格式损坏")
            }
            let p256Key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: chunks[0])
            let ephPubData = chunks[1]
            let sealedData = chunks[2]

            let ephPub = try P256.KeyAgreement.PublicKey(x963Representation: ephPubData)
            let ecdhSecret = try p256Key.sharedSecretFromKeyAgreement(with: ephPub)
            var ecdhSS = ecdhSecret.withUnsafeBytes { Data($0) }
            defer { Self.zeroMemory(&ecdhSS) }

            var ikm = Data()
            ikm.append(ecdhSS)
            ikm.append(ephPubData)
            defer { Self.zeroMemory(&ikm) }

            let wrapKey = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: ikm),
                salt: Data("glassmonitor-se-p256-wrap-v1".utf8),
                info: Data("master-key-v1".utf8),
                outputByteCount: 32
            )
            let box = try AES.GCM.SealedBox(combined: sealedData)
            let secret = try AES.GCM.open(box, using: wrapKey, authenticating: Self.seMagicClassical)
            guard secret.count == 32 else { throw VaultSecurityError.decryptionFailed }
            return (secret, .secureEnclaveP256)
        } else {
            throw VaultSecurityError.secureEnclaveFailure("未知的安全隔区主密钥信封版本")
        }
    }

    private static func packChunks(magic: Data, chunks: [Data]) -> Data {
        var out = Data(magic)
        for chunk in chunks {
            var be = UInt32(chunk.count).bigEndian
            withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
            out.append(chunk)
        }
        return out
    }

    private static func unpackChunks(from body: Data) throws -> [Data] {
        var out: [Data] = []
        var idx = body.startIndex
        while idx < body.endIndex {
            guard body.endIndex - idx >= 4 else {
                throw VaultSecurityError.secureEnclaveFailure("信封块头截断")
            }
            let len = Int(
                (UInt32(body[idx]) << 24) |
                (UInt32(body[idx + 1]) << 16) |
                (UInt32(body[idx + 2]) << 8) |
                UInt32(body[idx + 3])
            )
            idx += 4
            guard len >= 0, len <= 32_768, body.endIndex - idx >= len else {
                throw VaultSecurityError.secureEnclaveFailure("信封块长度越界")
            }
            out.append(Data(body[idx..<(idx + len)]))
            idx += len
        }
        return out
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
