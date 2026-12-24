import CryptoKit
import Darwin
import Foundation
import Security

@_silgen_name("proc_pidpath")
private func gm_agent_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer?, _ buffersize: UInt32) -> Int32

public enum PrivateSSHAgentError: Error, LocalizedError {
    case agentStartFailed(String)
    case agentSyncFailed(String)
    case keyImportFailed(String)
    case passphraseRequired
    case incorrectPassphrase
    case scanFailed(String)

    public var errorDescription: String? {
        switch self {
        case .agentStartFailed(let msg): return "进程内 SSH 验签服务启动失败：\(msg)"
        case .agentSyncFailed(let msg): return "进程内 SSH 密钥同步/撤销失败：\(msg)"
        case .keyImportFailed(let msg): return "SSH 私钥导入失败：\(msg)"
        case .passphraseRequired: return "私钥受口令保护，请输入口令以一次性解密并转存至内置加密数据库"
        case .incorrectPassphrase: return "私钥口令不正确，无法解密"
        case .scanFailed(let msg): return "主机指纹扫描失败：\(msg)"
        }
    }
}

// MARK: - Bounded Subprocess Runner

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
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let out = runInternal(
                        executable: executable,
                        arguments: arguments,
                        env: env,
                        stdinData: stdinData,
                        timeoutSeconds: timeoutSeconds,
                        maxStdoutBytes: maxStdoutBytes,
                        maxStderrBytes: maxStderrBytes,
                        cancelBox: box
                    )
                    continuation.resume(returning: out)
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

        let stdinPipe: Pipe?
        if stdinData != nil {
            let p = Pipe()
            proc.standardInput = p
            stdinPipe = p
        } else {
            proc.standardInput = FileHandle.nullDevice
            stdinPipe = nil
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

        let stateLock = NSLock()
        var outBytes = Data()
        var errBytes = Data()
        var didTimeout = false

        let ioGroup = DispatchGroup()
        ioGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let chunk = readCapped(stdoutPipe.fileHandleForReading, limit: maxStdoutBytes)
            stateLock.withLock { outBytes = chunk }
            ioGroup.leave()
        }

        ioGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let chunk = readCapped(stderrPipe.fileHandleForReading, limit: maxStderrBytes)
            stateLock.withLock { errBytes = chunk }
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

// MARK: - OpenSSH Binary Wire Codec, ASN.1 DER & Multi-Algorithm Software Identity

private final class OpenSSHWireReader {
    private let data: Data
    private var offset: Int
    private let maxChunk: Int

    init(_ data: Data, maxChunk: Int = 262_144) {
        self.data = data
        self.offset = data.startIndex
        self.maxChunk = maxChunk
    }

    var remaining: Int { data.endIndex - offset }

    func readUInt8() throws -> UInt8 {
        guard offset < data.endIndex else { throw PrivateSSHAgentError.keyImportFailed("SSH 二进制流提前结束") }
        let b = data[offset]
        offset += 1
        return b
    }

    func readBool() throws -> Bool {
        (try readUInt8()) != 0
    }

    func readUInt32() throws -> UInt32 {
        guard remaining >= 4 else { throw PrivateSSHAgentError.keyImportFailed("SSH uint32 字段截断") }
        let v = (UInt32(data[offset]) << 24)
            | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8)
            | UInt32(data[offset + 3])
        offset += 4
        return v
    }

    func readData() throws -> Data {
        let len = Int(try readUInt32())
        guard len >= 0, len <= maxChunk, remaining >= len else {
            throw PrivateSSHAgentError.keyImportFailed("SSH 数据块长度越界 (\(len))")
        }
        let slice = Data(data[offset..<(offset + len)])
        offset += len
        return slice
    }

    func readString() throws -> String {
        let raw = try readData()
        guard let s = String(data: raw, encoding: .utf8) else {
            throw PrivateSSHAgentError.keyImportFailed("SSH 字符串非合法 UTF-8")
        }
        return s
    }

    func readPositiveMPInt(maxBytes: Int = 2048) throws -> Data {
        let len = Int(try readUInt32())
        guard len > 0, len <= maxBytes + 2, remaining >= len else {
            throw PrivateSSHAgentError.keyImportFailed("SSH mpint 长度越界")
        }
        let raw = Data(data[offset..<(offset + len)])
        offset += len
        if let first = raw.first, (first & 0x80) != 0 {
            throw PrivateSSHAgentError.keyImportFailed("SSH mpint 为负数")
        }
        let trimmed = raw.drop(while: { $0 == 0 })
        guard !trimmed.isEmpty, trimmed.count <= maxBytes else {
            throw PrivateSSHAgentError.keyImportFailed("SSH mpint 为零或超出位数上限")
        }
        return Data(trimmed)
    }
}

private struct OpenSSHWireWriter {
    private(set) var data = Data()

    mutating func appendRaw(_ raw: Data) {
        data.append(raw)
    }

    mutating func writeUInt8(_ v: UInt8) {
        data.append(v)
    }

    mutating func writeUInt32(_ v: UInt32) {
        var be = v.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    mutating func writeData(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    mutating func writeString(_ str: String) {
        writeData(Data(str.utf8))
    }

    mutating func writeMPInt(_ unsignedBE: Data) {
        guard let firstNonZero = unsignedBE.firstIndex(where: { $0 != 0 }) else {
            writeData(Data())
            return
        }
        let trimmed = Data(unsignedBE[firstNonZero...])
        if let hi = trimmed.first, hi >= 0x80 {
            var out = Data([0x00])
            out.append(trimmed)
            writeData(out)
        } else {
            writeData(trimmed)
        }
    }

    static func framePacket(_ payload: Data) -> Data {
        var w = OpenSSHWireWriter()
        w.writeData(payload)
        return w.data
    }
}

private enum SoftwareKeyASN1DER {
    static func encodeLength(_ len: Int) -> Data {
        if len < 0x80 { return Data([UInt8(len)]) }
        var tmp: [UInt8] = []
        var v = len
        while v > 0 {
            tmp.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
        }
        var out = Data([0x80 | UInt8(tmp.count)])
        out.append(contentsOf: tmp)
        return out
    }

    static func encodeTLV(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(encodeLength(content.count))
        out.append(content)
        return out
    }

    static func encodeUnsignedInteger(_ unsignedBE: Data) -> Data {
        let trimmed = unsignedBE.drop(while: { $0 == 0 })
        if trimmed.isEmpty {
            return encodeTLV(tag: 0x02, content: Data([0x00]))
        }
        var body = Data()
        if let hi = trimmed.first, (hi & 0x80) != 0 {
            body.append(0x00)
        }
        body.append(contentsOf: trimmed)
        return encodeTLV(tag: 0x02, content: body)
    }

    static func encodeSequence(_ items: [Data]) -> Data {
        var body = Data()
        for item in items { body.append(item) }
        return encodeTLV(tag: 0x30, content: body)
    }

    struct Cursor {
        let data: Data
        var offset: Int

        init(_ data: Data) {
            self.data = data
            self.offset = data.startIndex
        }

        var remaining: Int { data.endIndex - offset }

        mutating func readTLV() throws -> (tag: UInt8, value: Data) {
            guard remaining >= 2 else {
                throw PrivateSSHAgentError.keyImportFailed("ASN.1 DER 头部截断")
            }
            let tag = data[offset]
            offset += 1
            let firstLen = data[offset]
            offset += 1
            let length: Int
            if (firstLen & 0x80) == 0 {
                length = Int(firstLen)
            } else {
                let count = Int(firstLen & 0x7F)
                guard count >= 1, count <= 4, remaining >= count else {
                    throw PrivateSSHAgentError.keyImportFailed("ASN.1 DER 长度字段无效")
                }
                var acc = 0
                for _ in 0..<count {
                    acc = (acc << 8) | Int(data[offset])
                    offset += 1
                }
                length = acc
            }
            guard length >= 0, remaining >= length else {
                throw PrivateSSHAgentError.keyImportFailed("ASN.1 DER 内容截断")
            }
            let val = Data(data[offset..<(offset + length)])
            offset += length
            return (tag, val)
        }

        mutating func readUnsignedInteger() throws -> Data {
            let (tag, val) = try readTLV()
            guard tag == 0x02, !val.isEmpty else {
                throw PrivateSSHAgentError.keyImportFailed("ASN.1 DER 缺少预期 INTEGER")
            }
            if let hi = val.first, (hi & 0x80) != 0 {
                throw PrivateSSHAgentError.keyImportFailed("ASN.1 DER 拒绝负数 INTEGER")
            }
            let trimmed = val.drop(while: { $0 == 0 })
            return trimmed.isEmpty ? Data([0x00]) : Data(trimmed)
        }
    }

    static func bigUIntMod(_ dividend: Data, modulus divisor: Data) throws -> Data {
        let modBytes = Array(divisor.drop(while: { $0 == 0 }))
        guard !modBytes.isEmpty else {
            throw PrivateSSHAgentError.keyImportFailed("RSA 模数因子为零")
        }
        let numBytes = Array(dividend.drop(while: { $0 == 0 }))
        if numBytes.isEmpty { return Data([0]) }

        var rem = [UInt8](repeating: 0, count: modBytes.count + 1)
        defer {
            for i in rem.indices { rem[i] = 0 }
        }

        func remGreaterOrEqualMod() -> Bool {
            if rem[0] != 0 { return true }
            for i in 0..<modBytes.count {
                let r = rem[i + 1]
                let m = modBytes[i]
                if r != m { return r > m }
            }
            return true
        }

        func subtractModFromRem() {
            var borrow = 0
            for i in stride(from: modBytes.count - 1, through: 0, by: -1) {
                let diff = Int(rem[i + 1]) - Int(modBytes[i]) - borrow
                if diff < 0 {
                    rem[i + 1] = UInt8((diff + 256) & 0xFF)
                    borrow = 1
                } else {
                    rem[i + 1] = UInt8(diff & 0xFF)
                    borrow = 0
                }
            }
            rem[0] = UInt8(max(0, Int(rem[0]) - borrow))
        }

        for byte in numBytes {
            for bitIdx in stride(from: 7, through: 0, by: -1) {
                var carry = (byte >> bitIdx) & 1
                for j in stride(from: rem.count - 1, through: 0, by: -1) {
                    let nextCarry = (rem[j] >> 7) & 1
                    rem[j] = (rem[j] << 1) | carry
                    carry = nextCarry
                }
                if remGreaterOrEqualMod() {
                    subtractModFromRem()
                }
            }
        }
        let trimmed = rem.drop(while: { $0 == 0 })
        return trimmed.isEmpty ? Data([0]) : Data(trimmed)
    }

    static func buildRSAPrivateKeyPKCS1DER(n: Data, e: Data, d: Data, iqmp: Data, p: Data, q: Data) throws -> Data {
        guard let pLast = p.last, (pLast & 1) == 1,
              let qLast = q.last, (qLast & 1) == 1 else {
            throw PrivateSSHAgentError.keyImportFailed("RSA 素数因子 p/q 无效")
        }
        var pm1 = p
        var qm1 = q
        defer {
            VaultCrypto.zeroMemory(&pm1)
            VaultCrypto.zeroMemory(&qm1)
        }
        pm1[pm1.count - 1] &= 0xFE
        qm1[qm1.count - 1] &= 0xFE
        var dmp1 = try bigUIntMod(d, modulus: pm1)
        var dmq1 = try bigUIntMod(d, modulus: qm1)
        defer {
            VaultCrypto.zeroMemory(&dmp1)
            VaultCrypto.zeroMemory(&dmq1)
        }
        return encodeSequence([
            encodeUnsignedInteger(Data([0x00])),
            encodeUnsignedInteger(n),
            encodeUnsignedInteger(e),
            encodeUnsignedInteger(d),
            encodeUnsignedInteger(p),
            encodeUnsignedInteger(q),
            encodeUnsignedInteger(dmp1),
            encodeUnsignedInteger(dmq1),
            encodeUnsignedInteger(iqmp),
        ])
    }
}

private enum SoftwareSSHKeySigner {
    case ed25519(Curve25519.Signing.PrivateKey)
    case p256(P256.Signing.PrivateKey)
    case p384(P384.Signing.PrivateKey)
    case p521(P521.Signing.PrivateKey)
    case rsa(SecKey)
}

private struct LoadedSSHIdentity: @unchecked Sendable {
    let keyId: String
    let keyType: String
    let publicKeyBlob: Data
    let publicKeyBase64: String
    let fingerprintSHA256: String
    let comment: String
    let signer: SoftwareSSHKeySigner

    func signSSHAgentBlob(data: Data, flags: UInt32) throws -> Data {
        switch signer {
        case .ed25519(let key):
            let sig = try key.signature(for: data)
            var outer = OpenSSHWireWriter()
            outer.writeString("ssh-ed25519")
            outer.writeData(Data(sig))
            return outer.data

        case .p256(let key):
            let raw = try key.signature(for: data).rawRepresentation
            var inner = OpenSSHWireWriter()
            inner.writeMPInt(Data(raw.prefix(32)))
            inner.writeMPInt(Data(raw.suffix(32)))
            var outer = OpenSSHWireWriter()
            outer.writeString("ecdsa-sha2-nistp256")
            outer.writeData(inner.data)
            return outer.data

        case .p384(let key):
            let raw = try key.signature(for: data).rawRepresentation
            var inner = OpenSSHWireWriter()
            inner.writeMPInt(Data(raw.prefix(48)))
            inner.writeMPInt(Data(raw.suffix(48)))
            var outer = OpenSSHWireWriter()
            outer.writeString("ecdsa-sha2-nistp384")
            outer.writeData(inner.data)
            return outer.data

        case .p521(let key):
            let raw = try key.signature(for: data).rawRepresentation
            var inner = OpenSSHWireWriter()
            inner.writeMPInt(Data(raw.prefix(66)))
            inner.writeMPInt(Data(raw.suffix(66)))
            var outer = OpenSSHWireWriter()
            outer.writeString("ecdsa-sha2-nistp521")
            outer.writeData(inner.data)
            return outer.data

        case .rsa(let secKey):
            let alg: SecKeyAlgorithm
            let sshAlgName: String
            if (flags & 0x04) != 0 {
                alg = .rsaSignatureMessagePKCS1v15SHA512
                sshAlgName = "rsa-sha2-512"
            } else if (flags & 0x02) != 0 {
                alg = .rsaSignatureMessagePKCS1v15SHA256
                sshAlgName = "rsa-sha2-256"
            } else {
                alg = .rsaSignatureMessagePKCS1v15SHA1
                sshAlgName = "ssh-rsa"
            }
            var cfErr: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(secKey, alg, data as CFData, &cfErr) as Data? else {
                let desc = cfErr?.takeRetainedValue().localizedDescription ?? "RSA 签名失败"
                throw PrivateSSHAgentError.agentSyncFailed(desc)
            }
            var outer = OpenSSHWireWriter()
            outer.writeString(sshAlgName)
            outer.writeData(sig)
            return outer.data
        }
    }
}

private enum OpenSSHSoftwareKeyCodec {
    static func makeECDSAPublicKeyBlob(curveName: String, x963: Data) -> Data {
        var w = OpenSSHWireWriter()
        w.writeString("ecdsa-sha2-\(curveName)")
        w.writeString(curveName)
        w.writeData(x963)
        return w.data
    }

    static func encodeOpenSSHPrivateKeyP384(_ key: P384.Signing.PrivateKey, comment: String) -> Data {
        let x963 = key.publicKey.x963Representation
        var rawScalar = key.rawRepresentation
        defer { VaultCrypto.zeroMemory(&rawScalar) }

        let pubBlob = makeECDSAPublicKeyBlob(curveName: "nistp384", x963: x963)
        let checkInt = UInt32.random(in: 0...UInt32.max)

        var priv = OpenSSHWireWriter()
        priv.writeUInt32(checkInt)
        priv.writeUInt32(checkInt)
        priv.writeString("ecdsa-sha2-nistp384")
        priv.writeString("nistp384")
        priv.writeData(x963)
        priv.writeMPInt(rawScalar)
        priv.writeString(comment)
        var padByte: UInt8 = 1
        while (priv.data.count % 8) != 0 {
            priv.writeUInt8(padByte)
            padByte &+= 1
        }
        var privPayload = priv.data
        defer { VaultCrypto.zeroMemory(&privPayload) }

        var outer = OpenSSHWireWriter()
        outer.appendRaw(Data("openssh-key-v1\0".utf8))
        outer.writeString("none")
        outer.writeString("none")
        outer.writeData(Data())
        outer.writeUInt32(1)
        outer.writeData(pubBlob)
        outer.writeData(privPayload)
        var outerData = outer.data
        defer { VaultCrypto.zeroMemory(&outerData) }

        let b64 = outerData.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + b64 + "\n-----END OPENSSH PRIVATE KEY-----\n"
        return Data(pem.utf8)
    }

    static func loadSoftwareIdentity(
        keyId: String,
        comment: String,
        rawPEM: Data,
        expectedKeyRecord: ManagedSSHKey? = nil
    ) throws -> LoadedSSHIdentity {
        guard rawPEM.count >= 64, rawPEM.count <= 65_536 else {
            throw PrivateSSHAgentError.keyImportFailed("私钥长度异常（允许 64 B – 64 KiB）")
        }
        let parsed = try parsePEMIdentity(keyId: keyId, comment: comment, rawPEM: rawPEM)
        if let expected = expectedKeyRecord {
            guard parsed.keyType == expected.keyType,
                  parsed.publicKeyBase64 == expected.publicKey,
                  parsed.fingerprintSHA256 == expected.fingerprintSHA256 else {
                throw PrivateSSHAgentError.agentSyncFailed("解密后的私钥与数据库登记公钥指纹不一致")
            }
        }
        return parsed
    }

    private static func extractPEMBlock(_ raw: Data) throws -> (label: String, der: Data) {
        guard let text = String(data: raw, encoding: .utf8) else {
            throw PrivateSSHAgentError.keyImportFailed("私钥不是合法的 UTF-8 PEM 文本")
        }
        if text.contains("Proc-Type: 4,ENCRYPTED")
            || text.contains("DEK-Info:")
            || text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            throw PrivateSSHAgentError.passphraseRequired
        }
        let lines = text.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }

        var searchFrom = 0
        var foundBegin: Int? = nil
        var foundLabel = ""
        while searchFrom < lines.count {
            guard let idx = lines[searchFrom...].firstIndex(where: { $0.hasPrefix("-----BEGIN ") && $0.hasSuffix("-----") }) else {
                break
            }
            let lbl = String(lines[idx].dropFirst("-----BEGIN ".count).dropLast("-----".count))
            if lbl == "EC PARAMETERS" {
                let paramEnd = "-----END EC PARAMETERS-----"
                guard let endParamIdx = lines[(idx + 1)...].firstIndex(of: paramEnd) else {
                    throw PrivateSSHAgentError.keyImportFailed("EC PARAMETERS 块缺少结束标记")
                }
                searchFrom = endParamIdx + 1
                continue
            }
            foundBegin = idx
            foundLabel = lbl
            break
        }

        guard let beginIdx = foundBegin, !foundLabel.isEmpty else {
            throw PrivateSSHAgentError.keyImportFailed("未找到有效的 PEM 私钥起始标记")
        }
        let endMarker = "-----END \(foundLabel)-----"
        guard let endIdx = lines[(beginIdx + 1)...].firstIndex(of: endMarker) else {
            throw PrivateSSHAgentError.keyImportFailed("PEM 私钥缺少结束标记")
        }
        if lines[(endIdx + 1)...].contains(where: { $0.hasPrefix("-----BEGIN ") && $0 != "-----BEGIN EC PARAMETERS-----" }) {
            throw PrivateSSHAgentError.keyImportFailed("私钥文件必须仅包含单个有效 SSH 私钥")
        }
        let bodyLines = lines[(beginIdx + 1)..<endIdx].filter { !$0.isEmpty && !$0.contains(":") }
        guard let der = Data(base64Encoded: bodyLines.joined()), !der.isEmpty else {
            throw PrivateSSHAgentError.keyImportFailed("PEM 私钥 Base64 内容无效")
        }
        return (foundLabel, der)
    }

    private static func makeRSASecKey(pkcs1DER: Data) throws -> (secKey: SecKey, pubBlob: Data) {
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(pkcs1DER as CFData, attrs as CFDictionary, &cfErr),
              let pubSec = SecKeyCopyPublicKey(secKey),
              let pubDER = SecKeyCopyExternalRepresentation(pubSec, &cfErr) as Data? else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "无效的 RSA 私钥参数"
            throw PrivateSSHAgentError.keyImportFailed(desc)
        }
        var cur = SoftwareKeyASN1DER.Cursor(pubDER)
        let (seqTag, seqVal) = try cur.readTLV()
        guard seqTag == 0x30, cur.remaining == 0 else {
            throw PrivateSSHAgentError.keyImportFailed("RSAPublicKey DER 结构异常")
        }
        var seqCur = SoftwareKeyASN1DER.Cursor(seqVal)
        let n = try seqCur.readUnsignedInteger()
        let e = try seqCur.readUnsignedInteger()
        guard n.count >= 128 else {
            throw PrivateSSHAgentError.keyImportFailed("拒绝低于 1024 位的弱 RSA 密钥")
        }

        let probe = Data("gm-rsa-selfcheck".utf8)
        guard let testSig = SecKeyCreateSignature(secKey, .rsaSignatureMessagePKCS1v15SHA256, probe as CFData, &cfErr),
              SecKeyVerifySignature(pubSec, .rsaSignatureMessagePKCS1v15SHA256, probe as CFData, testSig, &cfErr) else {
            throw PrivateSSHAgentError.keyImportFailed("RSA 公私钥配对自检失败")
        }

        var w = OpenSSHWireWriter()
        w.writeString("ssh-rsa")
        w.writeMPInt(e)
        w.writeMPInt(n)
        return (secKey, w.data)
    }

    private static func parseSEC1ECPrivateKey(
        keyId: String,
        comment: String,
        sec1DER: Data,
        outerAlgParams: Data? = nil
    ) throws -> LoadedSSHIdentity {
        var cur = SoftwareKeyASN1DER.Cursor(sec1DER)
        let (seqTag, seqVal) = try cur.readTLV()
        guard seqTag == 0x30 else {
            throw PrivateSSHAgentError.keyImportFailed("EC 私钥 SEC1 SEQUENCE 无效")
        }
        var sc = SoftwareKeyASN1DER.Cursor(seqVal)
        _ = try sc.readUnsignedInteger()
        var (privTag, rawScalar) = try sc.readTLV()
        defer { VaultCrypto.zeroMemory(&rawScalar) }
        guard privTag == 0x04, !rawScalar.isEmpty else {
            throw PrivateSSHAgentError.keyImportFailed("EC 私钥标量字段缺失")
        }

        var curveOIDBytes = outerAlgParams ?? Data()
        var explicitPubX963: Data? = nil
        while sc.remaining > 0 {
            let (ctxTag, ctxVal) = try sc.readTLV()
            if ctxTag == 0xA0 {
                curveOIDBytes = ctxVal
            } else if ctxTag == 0xA1 {
                var bc = SoftwareKeyASN1DER.Cursor(ctxVal)
                let (bitTag, bitVal) = try bc.readTLV()
                if bitTag == 0x03, bitVal.count > 2, bitVal.first == 0x00 {
                    explicitPubX963 = Data(bitVal.dropFirst())
                }
            }
        }

        let oidP256 = Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
        let oidP384 = Data([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22])
        let oidP521 = Data([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23])

        let curveName: String
        let scalarLen: Int
        if curveOIDBytes.range(of: oidP256) != nil {
            curveName = "nistp256"; scalarLen = 32
        } else if curveOIDBytes.range(of: oidP384) != nil {
            curveName = "nistp384"; scalarLen = 48
        } else if curveOIDBytes.range(of: oidP521) != nil {
            curveName = "nistp521"; scalarLen = 66
        } else if explicitPubX963?.count == 65 || (explicitPubX963 == nil && rawScalar.count == 32) {
            curveName = "nistp256"; scalarLen = 32
        } else if explicitPubX963?.count == 97 || (explicitPubX963 == nil && rawScalar.count == 48) {
            curveName = "nistp384"; scalarLen = 48
        } else if explicitPubX963?.count == 133 || (explicitPubX963 == nil && (rawScalar.count == 66 || rawScalar.count == 65)) {
            curveName = "nistp521"; scalarLen = 66
        } else {
            throw PrivateSSHAgentError.keyImportFailed("不支持的椭圆曲线类型（仅支持 NIST P-256 / P-384 / P-521）")
        }

        let trimmed = rawScalar.drop(while: { $0 == 0 })
        guard !trimmed.isEmpty, trimmed.count <= scalarLen else {
            throw PrivateSSHAgentError.keyImportFailed("EC 私钥标量长度异常")
        }
        var fixedScalar = Data(repeating: 0, count: scalarLen - trimmed.count) + Data(trimmed)
        defer { VaultCrypto.zeroMemory(&fixedScalar) }

        let kt = "ecdsa-sha2-\(curveName)"
        let x963: Data
        let signer: SoftwareSSHKeySigner
        switch scalarLen {
        case 32:
            let ck = try P256.Signing.PrivateKey(rawRepresentation: fixedScalar)
            x963 = ck.publicKey.x963Representation
            signer = .p256(ck)
        case 48:
            let ck = try P384.Signing.PrivateKey(rawRepresentation: fixedScalar)
            x963 = ck.publicKey.x963Representation
            signer = .p384(ck)
        default:
            let ck = try P521.Signing.PrivateKey(rawRepresentation: fixedScalar)
            x963 = ck.publicKey.x963Representation
            signer = .p521(ck)
        }
        if let expPub = explicitPubX963, !gmConstantTimeEqual(expPub, x963) {
            throw PrivateSSHAgentError.keyImportFailed("EC 私钥推导公钥与嵌入公钥不匹配（可能为非 NIST 曲线）")
        }
        let pubBlob = makeECDSAPublicKeyBlob(curveName: curveName, x963: x963)
        return try finalizeIdentity(keyId: keyId, comment: comment, keyType: kt, pubBlob: pubBlob, signer: signer)
    }

    private static func finalizeIdentity(
        keyId: String,
        comment: String,
        keyType: String,
        pubBlob: Data,
        signer: SoftwareSSHKeySigner
    ) throws -> LoadedSSHIdentity {
        let pubB64 = pubBlob.base64EncodedString()
        guard SSHInputValidator.isSafeKeyType(keyType),
              SSHInputValidator.isSafePublicKeyBase64(pubB64),
              let fp = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pubB64)") else {
            throw PrivateSSHAgentError.keyImportFailed("无法计算有效的 SHA256 公钥指纹")
        }
        return LoadedSSHIdentity(
            keyId: keyId,
            keyType: keyType,
            publicKeyBlob: pubBlob,
            publicKeyBase64: pubB64,
            fingerprintSHA256: fp,
            comment: comment,
            signer: signer
        )
    }

    private static func parsePEMIdentity(keyId: String, comment: String, rawPEM: Data) throws -> LoadedSSHIdentity {
        var (label, der) = try extractPEMBlock(rawPEM)
        defer { VaultCrypto.zeroMemory(&der) }

        if label == "OPENSSH PRIVATE KEY" {
            let magic = Data("openssh-key-v1\0".utf8)
            guard der.count > magic.count, der.prefix(magic.count) == magic else {
                throw PrivateSSHAgentError.keyImportFailed("openssh-key-v1 魔数头无效")
            }
            let r = OpenSSHWireReader(Data(der.dropFirst(magic.count)))
            let cipher = try r.readString()
            let kdf = try r.readString()
            _ = try r.readData() // kdfoptions
            let numKeys = try r.readUInt32()
            guard numKeys == 1 else {
                throw PrivateSSHAgentError.keyImportFailed("私钥文件必须仅包含单个有效 SSH 私钥")
            }
            let pubBlob = try r.readData()
            var privBlock = try r.readData()
            defer { VaultCrypto.zeroMemory(&privBlock) }
            guard r.remaining == 0 else {
                throw PrivateSSHAgentError.keyImportFailed("openssh-key-v1 尾部存在多余字节")
            }

            if cipher != "none" || kdf != "none" {
                throw PrivateSSHAgentError.passphraseRequired
            }

            let pr = OpenSSHWireReader(privBlock)
            let c1 = try pr.readUInt32()
            let c2 = try pr.readUInt32()
            guard c1 == c2 else {
                throw PrivateSSHAgentError.passphraseRequired
            }
            let kt = try pr.readString()

            let signer: SoftwareSSHKeySigner
            let expectedPubBlob: Data

            switch kt {
            case "ssh-ed25519":
                let pub = try pr.readData()
                var priv = try pr.readData()
                defer { VaultCrypto.zeroMemory(&priv) }
                guard pub.count == 32, priv.count == 64,
                      gmConstantTimeEqual(Data(priv.suffix(32)), pub) else {
                    throw PrivateSSHAgentError.keyImportFailed("Ed25519 私钥结构无效")
                }
                let ck = try Curve25519.Signing.PrivateKey(rawRepresentation: priv.prefix(32))
                guard gmConstantTimeEqual(ck.publicKey.rawRepresentation, pub) else {
                    throw PrivateSSHAgentError.keyImportFailed("Ed25519 公私钥不匹配")
                }
                var w = OpenSSHWireWriter()
                w.writeString("ssh-ed25519")
                w.writeData(pub)
                expectedPubBlob = w.data
                signer = .ed25519(ck)

            case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
                let curve = try pr.readString()
                let q = try pr.readData()
                var d = try pr.readPositiveMPInt(maxBytes: 72)
                defer { VaultCrypto.zeroMemory(&d) }
                let scalarLen: Int
                switch (kt, curve) {
                case ("ecdsa-sha2-nistp256", "nistp256"): scalarLen = 32
                case ("ecdsa-sha2-nistp384", "nistp384"): scalarLen = 48
                case ("ecdsa-sha2-nistp521", "nistp521"): scalarLen = 66
                default:
                    throw PrivateSSHAgentError.keyImportFailed("ECDSA 曲线参数不匹配")
                }
                guard d.count <= scalarLen else {
                    throw PrivateSSHAgentError.keyImportFailed("ECDSA 私钥标量溢出")
                }
                var fixedD = Data(repeating: 0, count: scalarLen - d.count) + d
                defer { VaultCrypto.zeroMemory(&fixedD) }

                let derivedX963: Data
                switch scalarLen {
                case 32:
                    let ck = try P256.Signing.PrivateKey(rawRepresentation: fixedD)
                    derivedX963 = ck.publicKey.x963Representation
                    signer = .p256(ck)
                case 48:
                    let ck = try P384.Signing.PrivateKey(rawRepresentation: fixedD)
                    derivedX963 = ck.publicKey.x963Representation
                    signer = .p384(ck)
                default:
                    let ck = try P521.Signing.PrivateKey(rawRepresentation: fixedD)
                    derivedX963 = ck.publicKey.x963Representation
                    signer = .p521(ck)
                }
                guard gmConstantTimeEqual(derivedX963, q) else {
                    throw PrivateSSHAgentError.keyImportFailed("ECDSA 公私钥不匹配")
                }
                expectedPubBlob = makeECDSAPublicKeyBlob(curveName: curve, x963: q)

            case "ssh-rsa":
                let n = try pr.readPositiveMPInt(maxBytes: 2048)
                let e = try pr.readPositiveMPInt(maxBytes: 64)
                var d = try pr.readPositiveMPInt(maxBytes: 2048)
                var iqmp = try pr.readPositiveMPInt(maxBytes: 2048)
                var p = try pr.readPositiveMPInt(maxBytes: 1024)
                var q = try pr.readPositiveMPInt(maxBytes: 1024)
                defer {
                    VaultCrypto.zeroMemory(&d)
                    VaultCrypto.zeroMemory(&iqmp)
                    VaultCrypto.zeroMemory(&p)
                    VaultCrypto.zeroMemory(&q)
                }
                var pkcs1 = try SoftwareKeyASN1DER.buildRSAPrivateKeyPKCS1DER(n: n, e: e, d: d, iqmp: iqmp, p: p, q: q)
                defer { VaultCrypto.zeroMemory(&pkcs1) }
                let (secKey, builtPub) = try makeRSASecKey(pkcs1DER: pkcs1)
                expectedPubBlob = builtPub
                signer = .rsa(secKey)

            default:
                throw PrivateSSHAgentError.keyImportFailed("不支持的 SSH 密钥类型：\(kt)（支持 Ed25519、ECDSA P-256/P-384/P-521 与 RSA）")
            }

            _ = try pr.readData() // comment
            let padLen = pr.remaining
            guard padLen < 16 else {
                throw PrivateSSHAgentError.keyImportFailed("openssh-key-v1 填充长度异常")
            }
            if padLen > 0 {
                for i in 1...padLen {
                    let b = try pr.readUInt8()
                    guard b == UInt8(i) else {
                        throw PrivateSSHAgentError.keyImportFailed("openssh-key-v1 填充校验失败")
                    }
                }
            }
            guard gmConstantTimeEqual(pubBlob, expectedPubBlob) else {
                throw PrivateSSHAgentError.keyImportFailed("私钥头部公钥与私钥体不匹配")
            }
            return try finalizeIdentity(keyId: keyId, comment: comment, keyType: kt, pubBlob: pubBlob, signer: signer)
        }

        if label == "RSA PRIVATE KEY" {
            let (secKey, pubBlob) = try makeRSASecKey(pkcs1DER: der)
            return try finalizeIdentity(keyId: keyId, comment: comment, keyType: "ssh-rsa", pubBlob: pubBlob, signer: .rsa(secKey))
        }

        if label == "EC PRIVATE KEY" {
            return try parseSEC1ECPrivateKey(keyId: keyId, comment: comment, sec1DER: der)
        }

        if label == "PRIVATE KEY" {
            var cur = SoftwareKeyASN1DER.Cursor(der)
            let (seqTag, seqVal) = try cur.readTLV()
            guard seqTag == 0x30 else {
                throw PrivateSSHAgentError.keyImportFailed("PKCS#8 SEQUENCE 结构无效")
            }
            var sc = SoftwareKeyASN1DER.Cursor(seqVal)
            _ = try sc.readUnsignedInteger() // version
            let (algTag, algVal) = try sc.readTLV()
            var (octTag, octVal) = try sc.readTLV()
            defer { VaultCrypto.zeroMemory(&octVal) }
            guard algTag == 0x30, octTag == 0x04 else {
                throw PrivateSSHAgentError.keyImportFailed("PKCS#8 算法或私钥字段无效")
            }

            // Ed25519 OID: 1.3.101.112 (06 03 2B 65 70)
            if algVal.starts(with: Data([0x06, 0x03, 0x2B, 0x65, 0x70])) {
                var ic = SoftwareKeyASN1DER.Cursor(octVal)
                var (innerTag, seed) = try ic.readTLV()
                defer { VaultCrypto.zeroMemory(&seed) }
                guard innerTag == 0x04, seed.count == 32 else {
                    throw PrivateSSHAgentError.keyImportFailed("PKCS#8 Ed25519 种子长度无效")
                }
                let ck = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
                var w = OpenSSHWireWriter()
                w.writeString("ssh-ed25519")
                w.writeData(ck.publicKey.rawRepresentation)
                return try finalizeIdentity(keyId: keyId, comment: comment, keyType: "ssh-ed25519", pubBlob: w.data, signer: .ed25519(ck))
            }

            // EC Public Key OID: 1.2.840.10045.2.1 (06 07 2A 86 48 CE 3D 02 01)
            if algVal.starts(with: Data([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])) {
                return try parseSEC1ECPrivateKey(keyId: keyId, comment: comment, sec1DER: octVal, outerAlgParams: algVal)
            }

            // RSA Encryption OID: 1.2.840.113549.1.1.1 (06 09 2A 86 48 86 F7 0D 01 01 01)
            if algVal.starts(with: Data([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])) {
                let (secKey, pubBlob) = try makeRSASecKey(pkcs1DER: octVal)
                return try finalizeIdentity(keyId: keyId, comment: comment, keyType: "ssh-rsa", pubBlob: pubBlob, signer: .rsa(secKey))
            }
        }

        throw PrivateSSHAgentError.keyImportFailed("不支持的私钥编码格式：\(label)")
    }
}

// MARK: - In-Process Peer-Verified SSH Agent Socket Server (`LOCAL_PEERPID` + Direct Child `/usr/bin/ssh`)

private final class InProcessSSHAgentServer: @unchecked Sendable {
    private enum AgentMsg {
        static let failure: UInt8 = 5
        static let requestIdentities: UInt8 = 11
        static let identitiesAnswer: UInt8 = 12
        static let signRequest: UInt8 = 13
        static let signResponse: UInt8 = 14
        static let extensionReq: UInt8 = 27
        static let extensionFailure: UInt8 = 28
    }

    let socketPath: String
    private let listenFD: Int32
    private let wakeReadFD: Int32
    private let wakeWriteFD: Int32
    private let dirFD: Int32
    private let fileName: String
    private let boundDev: dev_t
    private let boundInode: UInt64

    private let stateLock = NSLock()
    private var identities: [LoadedSSHIdentity] = []
    private var isStopped = false
    private var listenFDClosed = false
    private var wakeWriteFDClosed = false
    private let acceptQueue = DispatchQueue(label: "com.uplayyou.glassmonitor.inproc-agent.accept", attributes: .concurrent)
    private let connSemaphore = DispatchSemaphore(value: 24)
    private let acceptExited = DispatchSemaphore(value: 0)

    init(directoryURL: URL, socketFileName: String) throws {
        let dirPath = directoryURL.standardizedFileURL.path
        let socketPath = directoryURL.appendingPathComponent(socketFileName).standardizedFileURL.path
        try SecureFS.validateSocketPathLength(socketPath)

        let openedDirFD = open(dirPath, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        guard openedDirFD >= 0 else {
            throw PrivateSSHAgentError.agentStartFailed("无法安全打开运行时私有目录")
        }
        var keepDirFD = false
        defer {
            if !keepDirFD { close(openedDirFD) }
        }

        var dirSt = stat()
        guard fstat(openedDirFD, &dirSt) == 0,
              (dirSt.st_mode & S_IFMT) == S_IFDIR,
              dirSt.st_uid == getuid(),
              (dirSt.st_mode & 0o077) == 0 else {
            throw PrivateSSHAgentError.agentStartFailed("运行时目录所有权或 0700 权限校验未通过")
        }

        let baseName = (socketFileName as NSString).lastPathComponent
        guard baseName == socketFileName, !baseName.isEmpty, !baseName.contains("/") else {
            throw PrivateSSHAgentError.agentStartFailed("非法 socket 文件名")
        }

        var existingSt = stat()
        if fstatat(openedDirFD, baseName, &existingSt, AT_SYMLINK_NOFOLLOW) == 0 {
            if (existingSt.st_mode & S_IFMT) == S_IFSOCK && existingSt.st_uid == getuid() {
                _ = unlinkat(openedDirFD, baseName, 0)
            } else {
                throw PrivateSSHAgentError.agentStartFailed("目标 socket 路径已存在非套接字文件")
            }
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw PrivateSSHAgentError.agentStartFailed("socket() 失败 (errno \(errno))")
        }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
            close(fd)
            throw PrivateSSHAgentError.agentStartFailed("FD_CLOEXEC 设置失败")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(socketPath.utf8CString)
        let maxSunLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard utf8.count <= maxSunLen else {
            close(fd)
            throw PrivateSSHAgentError.agentStartFailed("socket 路径超出 sun_path 上限")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for i in 0..<utf8.count {
                rawBuf[i] = UInt8(bitPattern: utf8[i])
            }
        }
        let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + MemoryLayout<UInt8>.size + utf8.count)
        let oldMask = umask(0o177)
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, addrLen)
            }
        }
        _ = umask(oldMask)
        guard bindRC == 0 else {
            let e = errno
            close(fd)
            throw PrivateSSHAgentError.agentStartFailed("bind() 失败 (errno \(e))")
        }
        guard chmod(socketPath, 0o600) == 0 else {
            close(fd)
            _ = unlinkat(openedDirFD, baseName, 0)
            throw PrivateSSHAgentError.agentStartFailed("chmod 0600 失败")
        }

        var boundSt = stat()
        let listenFlags = fcntl(fd, F_GETFL, 0)
        guard listenFlags >= 0,
              fcntl(fd, F_SETFL, listenFlags | O_NONBLOCK) == 0,
              fstatat(openedDirFD, baseName, &boundSt, AT_SYMLINK_NOFOLLOW) == 0,
              (boundSt.st_mode & S_IFMT) == S_IFSOCK,
              boundSt.st_uid == getuid(),
              (boundSt.st_mode & 0o777) == 0o600,
              listen(fd, 24) == 0 else {
            close(fd)
            _ = unlinkat(openedDirFD, baseName, 0)
            throw PrivateSSHAgentError.agentStartFailed("socket 权限校验或 listen() 失败")
        }

        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else {
            close(fd)
            _ = unlinkat(openedDirFD, baseName, 0)
            throw PrivateSSHAgentError.agentStartFailed("pipe() 失败 (errno \(errno))")
        }
        _ = fcntl(pipeFDs[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(pipeFDs[1], F_SETFD, FD_CLOEXEC)
        let rFlags = fcntl(pipeFDs[0], F_GETFL, 0)
        if rFlags >= 0 { _ = fcntl(pipeFDs[0], F_SETFL, rFlags | O_NONBLOCK) }
        let wFlags = fcntl(pipeFDs[1], F_GETFL, 0)
        if wFlags >= 0 { _ = fcntl(pipeFDs[1], F_SETFL, wFlags | O_NONBLOCK) }

        keepDirFD = true
        self.socketPath = socketPath
        self.listenFD = fd
        self.wakeReadFD = pipeFDs[0]
        self.wakeWriteFD = pipeFDs[1]
        self.dirFD = openedDirFD
        self.fileName = baseName
        self.boundDev = boundSt.st_dev
        self.boundInode = UInt64(boundSt.st_ino)

        acceptQueue.async { [weak self] in
            self?.acceptLoop()
        }
    }

    var isHealthy: Bool {
        let stopped = stateLock.withLock { isStopped }
        return !stopped && SecureFS.verifyPrivateSocket(socketPath)
    }

    func setIdentities(_ list: [LoadedSSHIdentity]) {
        stateLock.withLock {
            identities = list
        }
    }

    func currentIdentities() -> [LoadedSSHIdentity] {
        stateLock.withLock { identities }
    }

    private func closeListenFDOnce() {
        let shouldClose: Bool = stateLock.withLock {
            if listenFDClosed { return false }
            listenFDClosed = true
            return true
        }
        if shouldClose {
            close(listenFD)
        }
    }

    private func signalAndCloseWakeWriteFDOnce() {
        let shouldClose: Bool = stateLock.withLock {
            if wakeWriteFDClosed { return false }
            wakeWriteFDClosed = true
            return true
        }
        if shouldClose {
            var wakeByte: UInt8 = 1
            _ = Darwin.write(wakeWriteFD, &wakeByte, 1)
            close(wakeWriteFD)
        }
    }

    func stop() {
        let shouldClose: Bool = stateLock.withLock {
            if isStopped { return false }
            isStopped = true
            identities.removeAll()
            return true
        }
        guard shouldClose else { return }
        signalAndCloseWakeWriteFDOnce()

        var st = stat()
        if dirFD >= 0 {
            if fstatat(dirFD, fileName, &st, AT_SYMLINK_NOFOLLOW) == 0,
               (st.st_mode & S_IFMT) == S_IFSOCK,
               st.st_dev == boundDev,
               UInt64(st.st_ino) == boundInode {
                _ = unlinkat(dirFD, fileName, 0)
            }
            close(dirFD)
        }
        _ = acceptExited.wait(timeout: .now() + 1.0)
        closeListenFDOnce()
    }

    private func acceptLoop() {
        defer {
            closeListenFDOnce()
            close(wakeReadFD)
            acceptExited.signal()
        }
        while true {
            if stateLock.withLock({ isStopped }) { break }
            var pfds = [
                pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0),
                pollfd(fd: wakeReadFD, events: Int16(POLLIN), revents: 0),
            ]
            let prc = Darwin.poll(&pfds, 2, -1)
            if prc < 0 {
                if errno == EINTR { continue }
                if stateLock.withLock({ isStopped }) { break }
                usleep(25_000)
                continue
            }
            if pfds[1].revents != 0 || stateLock.withLock({ isStopped }) {
                break
            }
            if (pfds[0].revents & Int16(POLLIN)) == 0 {
                continue
            }
            while !stateLock.withLock({ isStopped }) {
                let clientFD = Darwin.accept(listenFD, nil, nil)
                if clientFD < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if stateLock.withLock({ isStopped }) {
                    close(clientFD)
                    break
                }
                let cFlags = fcntl(clientFD, F_GETFL, 0)
                var noSigPipe: Int32 = 1
                let configured = cFlags >= 0
                    && fcntl(clientFD, F_SETFL, cFlags & ~O_NONBLOCK) == 0
                    && fcntl(clientFD, F_SETFD, FD_CLOEXEC) == 0
                    && setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size)) == 0
                guard configured, connSemaphore.wait(timeout: .now()) == .success else {
                    close(clientFD)
                    continue
                }
                acceptQueue.async { [weak self] in
                    defer { self?.connSemaphore.signal() }
                    self?.handleClient(fd: clientFD)
                }
            }
        }
    }

    private func handleClient(fd: Int32) {
        defer { close(fd) }
        // Kernel-level peer verification: ONLY `/usr/bin/ssh` spawned as a direct child/descendant of THIS process may talk to us!
        guard let initialPeerPID = Self.verifyAuthorizedDirectSSHChild(fd: fd) else {
            return
        }

        var tv = timeval(tv_sec: 15, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        while true {
            guard let lenBytes = Self.readExact(fd: fd, count: 4) else { break }
            let pktLen = Int(
                (UInt32(lenBytes[0]) << 24) |
                (UInt32(lenBytes[1]) << 16) |
                (UInt32(lenBytes[2]) << 8) |
                UInt32(lenBytes[3])
            )
            guard pktLen >= 1, pktLen <= 262_144,
                  let payload = Self.readExact(fd: fd, count: pktLen) else {
                break
            }

            if payload.first == AgentMsg.signRequest {
                guard let currentPID = Self.verifyAuthorizedDirectSSHChild(fd: fd),
                      currentPID == initialPeerPID else {
                    break
                }
            }

            let (replyPayload, shouldClose) = processPacket(payload)
            let framed = OpenSSHWireWriter.framePacket(replyPayload)
            guard Self.writeAll(fd: fd, data: framed) else { break }
            if shouldClose { break }
        }
    }

    private func processPacket(_ payload: Data) -> (Data, Bool) {
        guard let msgType = payload.first else {
            return (Data([AgentMsg.failure]), false)
        }
        let body = Data(payload.dropFirst())

        switch msgType {
        case AgentMsg.requestIdentities:
            let snapshot = stateLock.withLock { identities }
            var w = OpenSSHWireWriter()
            w.writeUInt8(AgentMsg.identitiesAnswer)
            w.writeUInt32(UInt32(snapshot.count))
            for item in snapshot {
                w.writeData(item.publicKeyBlob)
                w.writeString(item.comment)
            }
            return (w.data, false)

        case AgentMsg.extensionReq:
            let r = OpenSSHWireReader(body)
            guard let extName = try? r.readString() else {
                return (Data([AgentMsg.failure]), true)
            }
            if extName == "session-bind@openssh.com" {
                _ = try? r.readData()
                _ = try? r.readData()
                _ = try? r.readData()
                let isForwarding = (try? r.readBool()) ?? true
                if isForwarding {
                    return (Data([AgentMsg.failure]), true)
                }
            }
            return (Data([AgentMsg.extensionFailure]), false)

        case AgentMsg.signRequest:
            guard !VaultCrypto.shared.isVaultLocked else {
                return (Data([AgentMsg.failure]), true)
            }
            do {
                let r = OpenSSHWireReader(body)
                let keyBlob = try r.readData()
                let dataToSign = try r.readData()
                let flags = try r.readUInt32()
                guard r.remaining == 0 else {
                    return (Data([AgentMsg.failure]), false)
                }
                let snapshot = stateLock.withLock { identities }
                guard let matched = snapshot.first(where: { gmConstantTimeEqual($0.publicKeyBlob, keyBlob) }) else {
                    return (Data([AgentMsg.failure]), false)
                }
                let sigBlob = try matched.signSSHAgentBlob(data: dataToSign, flags: flags)
                var w = OpenSSHWireWriter()
                w.writeUInt8(AgentMsg.signResponse)
                w.writeData(sigBlob)
                return (w.data, false)
            } catch {
                return (Data([AgentMsg.failure]), false)
            }

        default:
            return (Data([AgentMsg.failure]), false)
        }
    }

    private static func verifyAuthorizedDirectSSHChild(fd: Int32) -> pid_t? {
        var cred = xucred()
        var credLen = socklen_t(MemoryLayout<xucred>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &credLen) == 0,
              cred.cr_version == XUCRED_VERSION,
              cred.cr_uid == getuid() else {
            return nil
        }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        let myPID = getpid()
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen) == 0,
              peerPID > 1,
              peerPID != myPID else {
            return nil
        }

        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = gm_agent_proc_pidpath(peerPID, &pathBuf, UInt32(pathBuf.count))
        guard pathLen > 0, String(cString: pathBuf) == "/usr/bin/ssh" else {
            return nil
        }

        var cur = peerPID
        let myUID = getuid()
        for _ in 0..<3 {
            var info = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.size
            var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, cur]
            guard sysctl(&mib, 4, &info, &size, nil, 0) == 0,
                  size == MemoryLayout<kinfo_proc>.size,
                  info.kp_eproc.e_ucred.cr_uid == myUID else {
                return nil
            }
            let ppid = info.kp_eproc.e_ppid
            if ppid == myPID {
                return peerPID
            }
            if ppid <= 1 {
                return nil
            }
            cur = ppid
        }
        return nil
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var buf = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buf.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress!.advanced(by: offset), count - offset)
            }
            if n > 0 {
                offset += n
            } else if n == 0 {
                return nil
            } else if errno != EINTR {
                return nil
            }
        }
        return Data(buf)
    }

    private static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return true }
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                if n > 0 {
                    offset += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }
}

// MARK: - In-Process Multi-Algorithm SSH Agent Manager

public struct InspectedSSHKey: Sendable {
    public let keyType: String
    public let publicKey: String
    public let fingerprintSHA256: String
    public let storagePayload: Data
}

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
    private var server: InProcessSSHAgentServer?
    private var selectorURLsByKeyId: [String: URL] = [:]
    private var pinnedKeyCounts: [String: Int] = [:]
    private var activeActivityCount: Int = 0
    private var idleShutdownWorkItem: DispatchWorkItem?

    private let idleShutdownGraceSeconds: TimeInterval = 1.0

    private init() {}

    public func beginActivity(pinnedKeyId: String? = nil) -> ActivityToken {
        let cleanPin = pinnedKeyId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let pin: String? = (cleanPin?.isEmpty == false) ? cleanPin : nil
        queue.sync {
            idleShutdownWorkItem?.cancel()
            idleShutdownWorkItem = nil
            activeActivityCount += 1
            if let pin {
                pinnedKeyCounts[pin, default: 0] += 1
            }
        }
        return ActivityToken { [weak self] in
            self?.endActivity(pinnedKeyId: pin)
        }
    }

    private func endActivity(pinnedKeyId: String?) {
        queue.async { [weak self] in
            guard let self else { return }
            if let pin = pinnedKeyId, let cur = self.pinnedKeyCounts[pin] {
                if cur <= 1 {
                    self.pinnedKeyCounts.removeValue(forKey: pin)
                } else {
                    self.pinnedKeyCounts[pin] = cur - 1
                }
            }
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

    public func resyncIfBusy(activeKeyIds: Set<String>) {
        let isBusy: Bool = queue.sync { activeActivityCount > 0 }
        if isBusy {
            _ = try? syncActiveKeys(activeKeyIds: activeKeyIds)
        }
    }

    public func ensureRunning() throws -> String {
        try queue.sync { try ensureRunningLocked().socketPath }
    }

    @discardableResult
    public func syncActiveKeys(activeKeyIds: Set<String>) throws -> [String: String] {
        try queue.sync {
            let effectiveIds = activeKeyIds.union(pinnedKeyCounts.keys)
            let allKeys = MonitorDatabase.shared.listManagedKeys()
            let targetKeys = allKeys.filter { effectiveIds.contains($0.id) }

            let validIds = Set(targetKeys.map(\.id))
            for (oldId, url) in selectorURLsByKeyId where !validIds.contains(oldId) {
                try? FileManager.default.removeItem(at: url)
                selectorURLsByKeyId.removeValue(forKey: oldId)
            }

            if targetKeys.isEmpty {
                if activeActivityCount == 0 {
                    terminateAndPurgeSelectorsLocked()
                } else {
                    server?.setIdentities([])
                }
                return [:]
            }

            guard !VaultCrypto.shared.isVaultLocked else {
                throw VaultSecurityError.vaultLocked
            }

            let srv = try ensureRunningLocked()
            var loadedList: [LoadedSSHIdentity] = []
            var failedKeyErrors: [String: String] = [:]

            for key in targetKeys {
                guard !VaultCrypto.shared.isVaultLocked else {
                    srv.setIdentities([])
                    throw VaultSecurityError.vaultLocked
                }
                do {
                    let identity = try loadIdentityRecordLocked(for: key)
                    let pubURL = try writePublicKeySelectorFileLocked(for: key)
                    selectorURLsByKeyId[key.id] = pubURL
                    loadedList.append(identity)
                } catch VaultSecurityError.vaultLocked {
                    srv.setIdentities([])
                    throw VaultSecurityError.vaultLocked
                } catch {
                    failedKeyErrors[key.id] = error.localizedDescription
                    if let stalePub = selectorURLsByKeyId.removeValue(forKey: key.id) {
                        try? FileManager.default.removeItem(at: stalePub)
                    }
                }
            }

            srv.setIdentities(loadedList)
            return failedKeyErrors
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
            let srv = try ensureRunningLocked()
            var current = srv.currentIdentities()
            if !current.contains(where: { $0.fingerprintSHA256 == key.fingerprintSHA256 }) {
                let loaded = try loadIdentityRecordLocked(for: key)
                current.append(loaded)
                srv.setIdentities(current)
            }
            let pubURL = try writePublicKeySelectorFileLocked(for: key)
            selectorURLsByKeyId[key.id] = pubURL
            return (srv.socketPath, pubURL)
        }
    }

    public func clearAllIdentities() {
        queue.sync {
            server?.setIdentities([])
        }
    }

    public func shutdown() {
        queue.sync {
            idleShutdownWorkItem?.cancel()
            idleShutdownWorkItem = nil
            pinnedKeyCounts.removeAll()
            terminateAndPurgeSelectorsLocked()
        }
    }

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
        } catch let err {
            VaultCrypto.zeroMemory(&data)
            throw err
        }
    }

    /// Generate a brand-new dedicated `ecdsa-sha2-nistp384` keypair purely in memory via CryptoKit
    /// (zero temporary key files written to disk, zero subprocesses spawned).
    public func generateDedicatedECDSAP384Key(comment: String = "glassmonitor") throws -> InspectedSSHKey {
        let cleanComment = String(
            comment.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." || $0 == "@") }
                .prefix(48)
        )
        let effectiveComment = cleanComment.isEmpty ? "glassmonitor" : cleanComment
        let p384Key = P384.Signing.PrivateKey()
        var pem = OpenSSHSoftwareKeyCodec.encodeOpenSSHPrivateKeyP384(p384Key, comment: effectiveComment)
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

    public func validateAndInspectPEM(_ rawPEM: inout Data) throws -> (keyType: String, publicKey: String, fingerprintSHA256: String) {
        let loaded = try OpenSSHSoftwareKeyCodec.loadSoftwareIdentity(
            keyId: "inspect",
            comment: "glassmonitor",
            rawPEM: rawPEM
        )
        return (loaded.keyType, loaded.publicKeyBase64, loaded.fingerprintSHA256)
    }

    public func scanHostFingerprints(host: String, port: Int) async throws -> [TrustedHostFingerprint] {
        guard SSHInputValidator.isSafeHostOrAlias(host), (1...65535).contains(port) else {
            throw PrivateSSHAgentError.scanFailed("主机名或端口格式不合法")
        }
        let res = await BoundedProcessRunner.runAsync(
            executable: "/usr/bin/ssh-keyscan",
            arguments: ["-T", "4", "-t", "ed25519,ecdsa,rsa", "-p", "\(port)", "--", host],
            env: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 7.0,
            maxStdoutBytes: 65_536,
            maxStderrBytes: 16_384
        )
        guard res.exitCode == 0 else {
            throw PrivateSSHAgentError.scanFailed(res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        var seenTypes: Set<String> = []
        var out: [TrustedHostFingerprint] = []
        for rawLine in res.stdout.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 3 else { continue }
            let keyType = String(parts[1])
            let pubB64 = String(parts[2])
            guard SSHInputValidator.isSupportedHostKeyType(keyType),
                  SSHInputValidator.isSafeKeyType(keyType),
                  SSHInputValidator.isSafePublicKeyBase64(pubB64),
                  seenTypes.insert(keyType).inserted,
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
        out.sort { SSHInputValidator.hostKeyTypePriority($0.keyType) < SSHInputValidator.hostKeyTypePriority($1.keyType) }
        if out.isEmpty {
            throw PrivateSSHAgentError.scanFailed("未扫描到受支持的主机公钥（Ed25519 / ECDSA / RSA，目标可能不可达或端口错误）")
        }
        return out
    }

    public func lookupHostFingerprintsInUserKnownHosts(
        host: String,
        port: Int,
        isHostKeyAlias: Bool
    ) async -> [TrustedHostFingerprint] {
        guard SSHInputValidator.isSafeHostOrAlias(host), (1...65535).contains(port) else { return [] }
        let knownHostsURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".ssh", isDirectory: true)
            .appendingPathComponent("known_hosts")
        guard FileManager.default.fileExists(atPath: knownHostsURL.path),
              let rv = try? knownHostsURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              rv.isRegularFile == true,
              let size = rv.fileSize,
              size > 0 && size <= 4_194_304 else {
            return []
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
        guard res.exitCode == 0 else { return [] }

        var seenTypes: Set<String> = []
        var found: [TrustedHostFingerprint] = []
        for rawLine in res.stdout.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("@") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 3 else { continue }
            let keyType = String(parts[1])
            let pubB64 = String(parts[2])
            guard SSHInputValidator.isSupportedHostKeyType(keyType),
                  SSHInputValidator.isSafeKeyType(keyType),
                  SSHInputValidator.isSafePublicKeyBase64(pubB64),
                  seenTypes.insert(keyType).inserted,
                  let sha = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pubB64)") else {
                continue
            }
            found.append(TrustedHostFingerprint(
                host: host,
                port: port,
                isHostKeyAlias: isHostKeyAlias,
                keyType: keyType,
                publicKey: pubB64,
                fingerprintSHA256: sha,
                trustOrigin: .manualVerified
            ))
        }
        found.sort { SSHInputValidator.hostKeyTypePriority($0.keyType) < SSHInputValidator.hostKeyTypePriority($1.keyType) }
        return found
    }

    public func lookupRSAFingerprintInUserKnownHosts(
        host: String,
        port: Int,
        isHostKeyAlias: Bool
    ) async -> TrustedHostFingerprint? {
        await lookupHostFingerprintsInUserKnownHosts(
            host: host,
            port: port,
            isHostKeyAlias: isHostKeyAlias
        ).first
    }

    public struct UserSSHConfigResolution: Sendable {
        public let hostname: String
        public let port: Int
        public let username: String?
        public let hostKeyAlias: String?
        public let identityFiles: [String]
    }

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

    public func resolveCandidateIdentityFiles(for sshHost: String, port: Int?, username: String?) async -> [String] {
        (await resolveFromUserSSHConfigOnce(for: sshHost, port: port, username: username))?.identityFiles ?? []
    }

    // MARK: - Locked Internals

    private func ensureRunningLocked() throws -> InProcessSSHAgentServer {
        if let srv = server, srv.isHealthy {
            return srv
        }
        terminateAgentLocked()

        try SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)
        let sockName = "s-\(VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 4)).sock"
        let srv = try InProcessSSHAgentServer(directoryURL: SecureFS.agentRuntimeDirectory, socketFileName: sockName)
        self.server = srv
        return srv
    }

    private func loadIdentityRecordLocked(for key: ManagedSSHKey) throws -> LoadedSSHIdentity {
        var payload = try MonitorDatabase.shared.loadDecryptedKeyPEM(id: key.id)
        defer { VaultCrypto.zeroMemory(&payload) }
        if let legacyPath = Self.parseAppleKeychainReference(from: payload) {
            throw PrivateSSHAgentError.agentSyncFailed(
                "检测到旧版外部路径引用（\(legacyPath)），当前版本已统一将私钥存于内置加密库；请撤销后重新导入或生成专用 ECDSA P-384 密钥"
            )
        }
        let cleanComment = "glassmonitor-\(key.id.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })"
        return try OpenSSHSoftwareKeyCodec.loadSoftwareIdentity(
            keyId: key.id,
            comment: cleanComment,
            rawPEM: payload,
            expectedKeyRecord: key
        )
    }

    private func terminateAndPurgeSelectorsLocked() {
        terminateAgentLocked()
        for (_, url) in selectorURLsByKeyId {
            try? FileManager.default.removeItem(at: url)
        }
        selectorURLsByKeyId.removeAll()
    }

    private func terminateAgentLocked() {
        server?.stop()
        server = nil
    }

    private func writePublicKeySelectorFileLocked(for key: ManagedSSHKey) throws -> URL {
        let safeId = key.id.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        let url = SecureFS.agentRuntimeDirectory.appendingPathComponent("pub-\(safeId).pub")
        let line = "\(key.keyType) \(key.publicKey) glassmonitor-\(safeId)\n"
        try SecureFS.writePrivateFile(Data(line.utf8), to: url, excludeFromBackup: true)
        return url
    }
}

// MARK: - Default SSH Private Key Vault Migrator

public struct SSHKeyMigrationReport: Sendable {
    public let servers: [ServerConfig]
    public let newlyImportedKeys: Int
    public let linkedServers: Int
    public let skippedReasons: [String]
}

public struct DiscoveredSSHHostCandidate: Identifiable, Sendable {
    public var id: String { server.id }
    public let server: ServerConfig
    public let detectedKeyName: String?
    public let detectedFingerprints: [TrustedHostFingerprint]
    public var detectedFingerprint: TrustedHostFingerprint? { detectedFingerprints.first }
}

public enum SSHKeyMigrator {
    fileprivate static func expandIdentityFileCandidates(_ rawPaths: [String]) -> [String] {
        var out: [String] = []
        var seen: Set<String> = []
        for path in rawPaths {
            let expanded: [String]
            if path.contains("*") || path.contains("?") {
                var gt = glob_t()
                let rc = path.withCString { glob($0, 0, nil, &gt) }
                defer { globfree(&gt) }
                if rc == 0, let pathv = gt.gl_pathv {
                    expanded = (0..<Int(gt.gl_matchc)).compactMap { pathv[$0].map { String(cString: $0) } }
                } else {
                    expanded = []
                }
            } else {
                expanded = [path]
            }
            for item in expanded where !item.lowercased().hasSuffix(".pub") {
                let canonical = URL(fileURLWithPath: item).standardizedFileURL.path
                if seen.insert(canonical).inserted {
                    out.append(canonical)
                }
            }
        }
        return out
    }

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
            for canonical in expandIdentityFileCandidates(candidateKeys) {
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
            let detectedFPs = await PrivateSSHAgent.shared.lookupHostFingerprintsInUserKnownHosts(
                host: lookupHost,
                port: lookupPort,
                isHostKeyAlias: isAlias
            )

            results.append(DiscoveredSSHHostCandidate(
                server: srv,
                detectedKeyName: keyName,
                detectedFingerprints: detectedFPs
            ))
        }
        return results
    }

    public static func importKnownHostsFingerprints(_ candidates: [TrustedHostFingerprint]) throws -> Int {
        guard !candidates.isEmpty else { return 0 }
        let existing = try MonitorDatabase.shared.listVerifiedHostFingerprints()
        let existingSlots = Set(existing.map { "\($0.host)|\($0.port)|\($0.isHostKeyAlias ? 1 : 0)|\($0.keyType)" })

        var seenNew: Set<String> = []
        var toInsert: [TrustedHostFingerprint] = []
        for fp in candidates where SSHInputValidator.isSupportedHostKeyType(fp.keyType) {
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

            var rawCandidates: [String] = []
            if let explicit = updatedServers[idx].identityFile?.trimmingCharacters(in: .whitespacesAndNewlines),
               !explicit.isEmpty {
                rawCandidates.append((explicit as NSString).expandingTildeInPath)
            } else {
                let resolved = await PrivateSSHAgent.shared.resolveCandidateIdentityFiles(
                    for: updatedServers[idx].sshHost,
                    port: updatedServers[idx].port,
                    username: updatedServers[idx].username
                )
                rawCandidates.append(contentsOf: resolved)
            }

            var migratedForHost = false
            var lastReason: String? = nil

            for canonical in expandIdentityFileCandidates(rawCandidates) {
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
