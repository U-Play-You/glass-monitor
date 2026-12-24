import CryptoKit
import Darwin
import Foundation
import Security

@_silgen_name("proc_pidpath")
private func gm_agent_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer?, _ buffersize: UInt32) -> Int32

public enum PrivateSSHAgentError: Error, LocalizedError {
    case agentStartFailed(String)
    case agentSyncFailed(String)
    case keyGenerationFailed(String)
    case scanFailed(String)
    case provisionFailed(String)

    public var errorDescription: String? {
        switch self {
        case .agentStartFailed(let msg): return "进程内 SSH 验签服务启动失败：\(msg)"
        case .agentSyncFailed(let msg): return "进程内 SSH 硬件密钥同步失败：\(msg)"
        case .keyGenerationFailed(let msg): return "安全隔区硬件密钥生成失败：\(msg)"
        case .scanFailed(let msg): return "主机指纹扫描失败：\(msg)"
        case .provisionFailed(let msg): return "安全隔区受限探针密钥远端部署失败：\(msg)"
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

// MARK: - OpenSSH Binary Wire Reader / Writer & Hardware SE Identity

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
        guard offset < data.endIndex else { throw PrivateSSHAgentError.agentSyncFailed("SSH 二进制流提前结束") }
        let b = data[offset]
        offset += 1
        return b
    }

    func readBool() throws -> Bool {
        (try readUInt8()) != 0
    }

    func readUInt32() throws -> UInt32 {
        guard remaining >= 4 else { throw PrivateSSHAgentError.agentSyncFailed("SSH uint32 字段截断") }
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
            throw PrivateSSHAgentError.agentSyncFailed("SSH 数据块长度越界 (\(len))")
        }
        let slice = Data(data[offset..<(offset + len)])
        offset += len
        return slice
    }

    func readString() throws -> String {
        let raw = try readData()
        guard let s = String(data: raw, encoding: .utf8) else {
            throw PrivateSSHAgentError.agentSyncFailed("SSH 字符串非合法 UTF-8")
        }
        return s
    }
}

private struct OpenSSHWireWriter {
    private(set) var data = Data()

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

private struct LoadedSSHIdentity: @unchecked Sendable {
    let keyId: String
    let keyType: String
    let publicKeyBlob: Data
    let publicKeyBase64: String
    let fingerprintSHA256: String
    let comment: String
    let toid: Data
    let x963Pub: Data

    func signSSHAgentBlob(data: Data) throws -> Data {
        let rawRS = try HardwareSEP384.signRawRS(data: data, toid: toid, expectedX963PublicKey: x963Pub)
        let r = Data(rawRS.prefix(48))
        let s = Data(rawRS.suffix(48))
        var inner = OpenSSHWireWriter()
        inner.writeMPInt(r)
        inner.writeMPInt(s)
        var outer = OpenSSHWireWriter()
        outer.writeString("ecdsa-sha2-nistp384")
        outer.writeData(inner.data)
        return outer.data
    }
}

private enum OpenSSHKeyCodec {
    static func makeECDSAPublicKeyBlob(curveName: String, x963: Data) -> Data {
        var w = OpenSSHWireWriter()
        w.writeString("ecdsa-sha2-\(curveName)")
        w.writeString(curveName)
        w.writeData(x963)
        return w.data
    }

    static func extractECDSAX963(fromPublicKeyBase64 pubB64: String, expectedCurve: String) throws -> Data {
        guard let blob = Data(base64Encoded: pubB64) else {
            throw PrivateSSHAgentError.agentSyncFailed("公钥 Base64 解码失败")
        }
        let r = OpenSSHWireReader(blob)
        let kt = try r.readString()
        let curve = try r.readString()
        let q = try r.readData()
        guard kt == "ecdsa-sha2-\(expectedCurve)", curve == expectedCurve, r.remaining == 0 else {
            throw PrivateSSHAgentError.agentSyncFailed("ECDSA 公钥曲线参数不匹配")
        }
        return q
    }

    static func loadHardwareIdentity(
        keyId: String,
        comment: String,
        payload: Data,
        expectedKeyRecord: ManagedSSHKey
    ) throws -> LoadedSSHIdentity {
        guard let toid = HardwareSEP384.parseTokenOID(from: payload) else {
            throw PrivateSSHAgentError.agentSyncFailed("非安全隔区硬件 P-384 Token 记录（软件私钥请使用 classic 普通版分支）")
        }
        let x963 = try extractECDSAX963(fromPublicKeyBase64: expectedKeyRecord.publicKey, expectedCurve: "nistp384")
        guard let blob = Data(base64Encoded: expectedKeyRecord.publicKey) else {
            throw PrivateSSHAgentError.agentSyncFailed("公钥 Base64 无效")
        }
        return LoadedSSHIdentity(
            keyId: keyId,
            keyType: "ecdsa-sha2-nistp384",
            publicKeyBlob: blob,
            publicKeyBase64: expectedKeyRecord.publicKey,
            fingerprintSHA256: expectedKeyRecord.fingerprintSHA256,
            comment: comment,
            toid: toid,
            x963Pub: x963
        )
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
    private var isStopped = false
    private var listenFDClosed = false
    private var wakeWriteFDClosed = false
    private var identities: [LoadedSSHIdentity] = []
    private let acceptQueue = DispatchQueue(label: "com.uplayyou.glassmonitor.inproc-ssh-agent", attributes: .concurrent)
    private let connSemaphore = DispatchSemaphore(value: 24)
    private let acceptExited = DispatchSemaphore(value: 0)

    init(socketPath: String) throws {
        try SecureFS.validateSocketPathLength(socketPath)
        let parentURL = URL(fileURLWithPath: socketPath).deletingLastPathComponent()
        try SecureFS.ensurePrivateDirectory(parentURL, excludeFromBackup: true)

        let openedDirFD = open(parentURL.path, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        guard openedDirFD >= 0 else {
            throw PrivateSSHAgentError.agentStartFailed("无法打开受保护的 socket 目录")
        }
        var keepDirFD = false
        defer {
            if !keepDirFD { close(openedDirFD) }
        }

        let baseName = URL(fileURLWithPath: socketPath).lastPathComponent
        var preSt = stat()
        if fstatat(openedDirFD, baseName, &preSt, AT_SYMLINK_NOFOLLOW) == 0 {
            if (preSt.st_mode & S_IFMT) == S_IFSOCK && preSt.st_uid == getuid() {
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
                _ = try r.readUInt32() // flags
                guard r.remaining == 0 else {
                    return (Data([AgentMsg.failure]), false)
                }
                let snapshot = stateLock.withLock { identities }
                guard let matched = snapshot.first(where: { gmConstantTimeEqual($0.publicKeyBlob, keyBlob) }) else {
                    return (Data([AgentMsg.failure]), false)
                }
                let sigBlob = try matched.signSSHAgentBlob(data: dataToSign)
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

// MARK: - Hardware SE Key Generation & In-Process SSH Agent Manager

public struct InspectedSSHKey: Sendable {
    public let keyType: String
    public let publicKey: String
    public let fingerprintSHA256: String
    public let storagePayload: Data
    public let isHardwareSE: Bool

    public init(
        keyType: String,
        publicKey: String,
        fingerprintSHA256: String,
        storagePayload: Data,
        isHardwareSE: Bool = true
    ) {
        self.keyType = keyType
        self.publicKey = publicKey
        self.fingerprintSHA256 = fingerprintSHA256
        self.storagePayload = storagePayload
        self.isHardwareSE = isHardwareSE
    }
}

/// Zero-subprocess, in-process peer-verified SSH agent manager backed strictly by Apple Silicon Secure Enclave:
/// - Never spawns `/usr/bin/ssh-agent` or `/usr/bin/ssh-add`
/// - Kernel `LOCAL_PEERPID` + parent-tree verification allows ONLY direct `/usr/bin/ssh` children of this app to request signatures
/// - Private keys are permanently sealed inside Apple Silicon Secure Enclave (`ecdsa-sha2-nistp384`, `unlockedDevice`)
/// - Automatically shuts down socket and purges cached master key 1s after SSH handshakes complete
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

    private let queue = DispatchQueue(label: "com.uplayyou.glassmonitor.private-agent")
    private var server: InProcessSSHAgentServer?
    private var loadedByKeyId: [String: LoadedSSHIdentity] = [:]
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
            VaultCrypto.shared.clearCachedKey()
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
            for oldId in Array(loadedByKeyId.keys) where !validIds.contains(oldId) {
                loadedByKeyId.removeValue(forKey: oldId)
            }

            if targetKeys.isEmpty {
                if activeActivityCount == 0 {
                    terminateAndPurgeSelectorsLocked()
                } else {
                    loadedByKeyId.removeAll()
                    server?.setIdentities([])
                }
                return [:]
            }

            guard !VaultCrypto.shared.isVaultLocked else {
                throw VaultSecurityError.vaultLocked
            }

            let srv = try ensureRunningLocked()
            var failedKeyErrors: [String: String] = [:]
            var nextMap: [String: LoadedSSHIdentity] = [:]

            for key in targetKeys {
                guard !VaultCrypto.shared.isVaultLocked else {
                    terminateAndPurgeSelectorsLocked()
                    throw VaultSecurityError.vaultLocked
                }
                do {
                    var payload = try MonitorDatabase.shared.loadDecryptedKeyPEM(id: key.id)
                    defer { VaultCrypto.zeroMemory(&payload) }
                    let identity = try OpenSSHKeyCodec.loadHardwareIdentity(
                        keyId: key.id,
                        comment: "glassmonitor-\(key.id.prefix(8))",
                        payload: payload,
                        expectedKeyRecord: key
                    )
                    guard identity.fingerprintSHA256 == key.fingerprintSHA256 else {
                        throw PrivateSSHAgentError.agentSyncFailed("密钥指纹校验不一致")
                    }
                    let pubURL = try writePublicKeySelectorFileLocked(for: key)
                    selectorURLsByKeyId[key.id] = pubURL
                    nextMap[key.id] = identity
                } catch VaultSecurityError.vaultLocked {
                    terminateAndPurgeSelectorsLocked()
                    throw VaultSecurityError.vaultLocked
                } catch {
                    failedKeyErrors[key.id] = error.localizedDescription
                    if let stalePub = selectorURLsByKeyId.removeValue(forKey: key.id) {
                        try? FileManager.default.removeItem(at: stalePub)
                    }
                }
            }

            loadedByKeyId = nextMap
            srv.setIdentities(Array(nextMap.values))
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
            if loadedByKeyId[key.id] == nil {
                var payload = try MonitorDatabase.shared.loadDecryptedKeyPEM(id: key.id)
                defer { VaultCrypto.zeroMemory(&payload) }
                let identity = try OpenSSHKeyCodec.loadHardwareIdentity(
                    keyId: key.id,
                    comment: "glassmonitor-\(key.id.prefix(8))",
                    payload: payload,
                    expectedKeyRecord: key
                )
                guard identity.fingerprintSHA256 == key.fingerprintSHA256 else {
                    throw PrivateSSHAgentError.agentSyncFailed("单密钥加载后指纹核验失败")
                }
                loadedByKeyId[key.id] = identity
                srv.setIdentities(Array(loadedByKeyId.values))
            }
            let pubURL = try writePublicKeySelectorFileLocked(for: key)
            selectorURLsByKeyId[key.id] = pubURL
            return (srv.socketPath, pubURL)
        }
    }

    public func shutdown() {
        queue.sync {
            idleShutdownWorkItem?.cancel()
            idleShutdownWorkItem = nil
            pinnedKeyCounts.removeAll()
            terminateAndPurgeSelectorsLocked()
        }
        VaultCrypto.shared.clearCachedKey()
    }

    /// Generate a dedicated Apple Silicon Secure Enclave `ecdsa-sha2-nistp384` (`unlockedDevice`) hardware keypair
    /// whose private key physically never leaves the Secure Enclave chip.
    public func generateDedicatedECDSAP384Key() throws -> InspectedSSHKey {
        guard HardwareSEP384.isAvailable else {
            throw VaultSecurityError.secureEnclaveUnavailable
        }
        let (toidPayload, x963) = try HardwareSEP384.generateUnlockedDeviceKey()
        let pubBlob = OpenSSHKeyCodec.makeECDSAPublicKeyBlob(curveName: "nistp384", x963: x963)
        let pubB64 = pubBlob.base64EncodedString()
        guard let fp = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "ecdsa-sha2-nistp384 \(pubB64)") else {
            throw PrivateSSHAgentError.keyGenerationFailed("无法计算安全隔区 P-384 公钥指纹")
        }
        return InspectedSSHKey(
            keyType: "ecdsa-sha2-nistp384",
            publicKey: pubB64,
            fingerprintSHA256: fp,
            storagePayload: toidPayload,
            isHardwareSE: true
        )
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

    // MARK: - Locked Internals

    private func ensureRunningLocked() throws -> InProcessSSHAgentServer {
        if let existing = server, existing.isHealthy {
            return existing
        }
        terminateAndPurgeSelectorsLocked()

        try SecureFS.ensurePrivateDirectory(SecureFS.agentRuntimeDirectory, excludeFromBackup: true)
        let sockName = "s-\(VaultCrypto.shortHexHash("\(getpid())|\(UUID().uuidString)", bytes: 4)).sock"
        let sockURL = SecureFS.agentRuntimeDirectory.appendingPathComponent(sockName)
        let srv = try InProcessSSHAgentServer(socketPath: sockURL.path)
        self.server = srv
        return srv
    }

    private func terminateAndPurgeSelectorsLocked() {
        server?.stop()
        server = nil
        loadedByKeyId.removeAll()
        for (_, url) in selectorURLsByKeyId {
            try? FileManager.default.removeItem(at: url)
        }
        selectorURLsByKeyId.removeAll()
    }

    private func writePublicKeySelectorFileLocked(for key: ManagedSSHKey) throws -> URL {
        let safeId = key.id.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        let url = SecureFS.agentRuntimeDirectory.appendingPathComponent("pub-\(safeId).pub")
        let line = "\(key.keyType) \(key.publicKey) glassmonitor-\(safeId)\n"
        try SecureFS.writePrivateFile(Data(line.utf8), to: url, excludeFromBackup: true)
        return url
    }
}

// MARK: - Hardware Secure Enclave + Zero-Script Inline `command="...",restrict` Auto-Provisioner

public struct ProvisionedServerResult: Sendable {
    public let server: ServerConfig
    public let key: ManagedSSHKey
    public let replacedLocalKeyId: String?
    public let remoteAuthorizedKeysPath: String
    public let probeSummary: String
}

public struct SSHSEProvisionBatchReport: Sendable {
    public let servers: [ServerConfig]
    public let replacedLocalKeyIds: Set<String>
    public let succeededNames: [String]
    public let failedReasons: [String]
}

public enum SSHKeyProvisioner {
    /// Zero-script inline POSIX `/bin/sh` read-only Linux `/proc` telemetry command enforced via OpenSSH `command="...",restrict`.
    /// Creates zero `.sh` files on the remote server and contains zero double-quotes or backslash escapes.
    public static let inlineRestrictedCommand: String =
        "/bin/sh -c 'PATH=/usr/bin:/bin:/run/current-system/sw/bin:${PATH:-}; head -n 1 /proc/stat /proc/uptime 2>/dev/null; head -n 512 /proc/net/dev /dev/null 2>/dev/null; case ${SSH_ORIGINAL_COMMAND:-} in *fast*) ;; *) sleep 0.25 2>/dev/null || sleep 1; echo ===GM2===; head -n 1 /proc/stat /proc/uptime 2>/dev/null; head -n 512 /proc/net/dev /dev/null 2>/dev/null;; esac; echo ===GM3===; head -n 40 /proc/uptime /proc/meminfo /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp1_input /sys/class/thermal/thermal_zone0/temp 2>/dev/null; :'"

    public static func restrictedAuthorizedKeysLine(for key: ManagedSSHKey) -> String {
        "command=\"\(inlineRestrictedCommand)\",restrict \(key.keyType) \(key.publicKey) glassmonitor-se"
    }

    public static func provisionHardwareSEKey(
        for server: ServerConfig,
        allServers: [ServerConfig],
        settings: AppSettings
    ) async throws -> ProvisionedServerResult {
        guard !VaultCrypto.shared.isVaultLocked else {
            throw VaultSecurityError.vaultLocked
        }
        guard HardwareSEP384.isAvailable else {
            throw VaultSecurityError.secureEnclaveUnavailable
        }
        let cleanHost = server.sshHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SSHInputValidator.isSafeHostOrAlias(cleanHost) else {
            throw PrivateSSHAgentError.provisionFailed("主机标识「\(server.sshHost)」不合法")
        }

        let allKeys = MonitorDatabase.shared.listManagedKeys()
        let oldKey = server.managedKeyId.flatMap { id in allKeys.first(where: { $0.id == id }) }

        // 1) Generate dedicated Apple Silicon Secure Enclave ECDSA P-384 (`unlockedDevice`) keypair
        let safeStem = String(cleanHost.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }.prefix(24))
        let baseName = safeStem.isEmpty ? "se-node" : "se-\(safeStem)"
        let usedNames = Set(allKeys.map(\.name))
        var finalKeyName = baseName
        var suffix = 2
        while usedNames.contains(finalKeyName) {
            finalKeyName = "\(baseName)-\(suffix)"
            suffix += 1
        }

        let generated = try PrivateSSHAgent.shared.generateDedicatedECDSAP384Key()
        let savedKey = try MonitorDatabase.shared.storeEncryptedKey(
            name: finalKeyName,
            keyType: generated.keyType,
            publicKey: generated.publicKey,
            fingerprintSHA256: generated.fingerprintSHA256,
            pemData: generated.storagePayload,
            isHardwareSE: true
        )

        let akLineWithNewline = restrictedAuthorizedKeysLine(for: savedKey) + "\n"
        let lineB64 = Data(akLineWithNewline.utf8).base64EncodedString()
        let installScript = buildRemoteInstallShell(
            authorizedKeysLineBase64: lineB64,
            newPubBase64: savedKey.publicKey
        )

        // 1b) Ensure concrete endpoint fields & RSA host fingerprint are populated for isolated step-3 verification
        var workingServer = server
        let needsEndpointResolve = (workingServer.resolvedHostname?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            || workingServer.resolvedHostname == workingServer.sshHost
            || workingServer.port == nil
            || (workingServer.username?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        if needsEndpointResolve,
           let resolvedCfg = await PrivateSSHAgent.shared.resolveFromUserSSHConfigOnce(
               for: cleanHost,
               port: workingServer.port,
               username: workingServer.username
           ) {
            if workingServer.resolvedHostname?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true
                || workingServer.resolvedHostname == workingServer.sshHost {
                workingServer.resolvedHostname = resolvedCfg.hostname
            }
            if workingServer.port == nil { workingServer.port = resolvedCfg.port }
            if workingServer.username?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true {
                workingServer.username = resolvedCfg.username
            }
            if workingServer.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true {
                workingServer.hostKeyAlias = resolvedCfg.hostKeyAlias
            }
        }
        let isAlias = (workingServer.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
        let fpHost = isAlias ? (workingServer.hostKeyAlias ?? workingServer.effectiveHostname) : workingServer.effectiveHostname
        let fpPort = (workingServer.port.map { (1...65535).contains($0) ? $0 : 22 }) ?? 22
        let userFPs = await PrivateSSHAgent.shared.lookupHostFingerprintsInUserKnownHosts(
            host: fpHost,
            port: fpPort,
            isHostKeyAlias: isAlias
        )
        if !userFPs.isEmpty {
            _ = try? SSHKeyMigrator.importKnownHostsFingerprints(userFPs)
        }

        // 2) Deploy zero-script inline `command="/bin/sh -c 'head ...'",restrict` entry (separated by a blank line)
        // to remote `~/.ssh/authorized_keys` over user's existing `~/.ssh` login
        let remoteAKPath: String
        do {
            remoteAKPath = try await runBootstrapOverUserSSH(
                server: workingServer,
                remoteScript: installScript
            )
        } catch {
            try? MonitorDatabase.shared.deleteManagedKey(id: savedKey.id)
            throw error
        }

        // 3) End-to-end live verification using ONLY the new Hardware SE P-384 key & isolated ssh_config
        var candidateServer = workingServer
        candidateServer.managedKeyId = savedKey.id
        candidateServer.identityFile = nil
        let verifyRes = await SSHTelemetryClient.shared.testConnection(server: candidateServer, settings: settings)
        guard verifyRes.metrics.status == .online else {
            let rollbackScript = buildRemoteRetireOldSEKeyShell(oldSEPubBase64: savedKey.publicKey)
            _ = try? await runBootstrapOverUserSSH(
                server: workingServer,
                remoteScript: rollbackScript,
                expectProvisionMarker: false
            )
            try? MonitorDatabase.shared.deleteManagedKey(id: savedKey.id)
            throw PrivateSSHAgentError.provisionFailed(
                "远端已写入受限公钥，但独立回连验证未通过（已自动回滚远端新公钥）：\(verifyRes.metrics.errorMessage ?? verifyRes.summary)"
            )
        }

        // 4) Strict non-destructive key retention rule:
        // - NEVER remove user's daily login / software public keys from remote `~/.ssh/authorized_keys`!
        // - ONLY retire a previous `glassmonitor-se` restricted SE line when rotating an existing `isHardwareSE == true` key.
        var replacedLocalId: String? = nil
        if let prevKey = oldKey, prevKey.id != savedKey.id {
            replacedLocalId = prevKey.id
            if prevKey.isHardwareSE && prevKey.publicKey != savedKey.publicKey {
                let retireScript = buildRemoteRetireOldSEKeyShell(oldSEPubBase64: prevKey.publicKey)
                _ = try? await runBootstrapOverUserSSH(
                    server: workingServer,
                    remoteScript: retireScript,
                    expectProvisionMarker: false
                )
            }
        }

        return ProvisionedServerResult(
            server: candidateServer,
            key: savedKey,
            replacedLocalKeyId: replacedLocalId,
            remoteAuthorizedKeysPath: remoteAKPath,
            probeSummary: verifyRes.summary
        )
    }

    public static func provisionHardwareSEKeysBatch(
        for targetServers: [ServerConfig],
        allServers: [ServerConfig],
        settings: AppSettings
    ) async -> SSHSEProvisionBatchReport {
        var workingAll = allServers
        var updatedTargets: [ServerConfig] = []
        var replacedIds: Set<String> = []
        var succeeded: [String] = []
        var failed: [String] = []

        for srv in targetServers {
            do {
                let res = try await provisionHardwareSEKey(for: srv, allServers: workingAll, settings: settings)
                updatedTargets.append(res.server)
                if let oldId = res.replacedLocalKeyId {
                    replacedIds.insert(oldId)
                }
                if let idx = workingAll.firstIndex(where: { $0.id == srv.id }) {
                    workingAll[idx] = res.server
                }
                succeeded.append(srv.name)
            } catch {
                updatedTargets.append(srv)
                failed.append("\(srv.name)（\(error.localizedDescription)）")
            }
        }

        return SSHSEProvisionBatchReport(
            servers: updatedTargets,
            replacedLocalKeyIds: replacedIds,
            succeededNames: succeeded,
            failedReasons: failed
        )
    }

    public static func pruneUnreferencedReplacedKeys(_ replacedIds: Set<String>) {
        guard !replacedIds.isEmpty else { return }
        let referencedIds = Set(MonitorDatabase.shared.loadServers().compactMap(\.managedKeyId))
        for oldId in replacedIds where !referencedIds.contains(oldId) {
            try? MonitorDatabase.shared.deleteManagedKey(id: oldId)
        }
    }

    static func buildRemoteInstallShell(
        authorizedKeysLineBase64: String,
        newPubBase64: String
    ) -> String {
        precondition(
            SSHInputValidator.isSafePublicKeyBase64(newPubBase64)
            && authorizedKeysLineBase64.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "/" || $0 == "=") }
        )
        return #"""
        set -eu
        umask 077
        HOME_DIR="${HOME:-$(pwd -P)}"
        case "$HOME_DIR" in
          /*) ;;
          *) echo "GM_ERR_INVALID_HOME" >&2; exit 21 ;;
        esac
        case "$HOME_DIR" in
          *[!A-Za-z0-9._/-]*) echo "GM_ERR_UNSAFE_HOME" >&2; exit 22 ;;
        esac
        SSH_DIR="$HOME_DIR/.ssh"
        mkdir -p "$SSH_DIR"
        chmod 700 "$SSH_DIR"
        if [ -L "$SSH_DIR" ]; then
          echo "GM_ERR_SYMLINK_SSH_DIR" >&2
          exit 23
        fi

        AUTH_KEYS="$SSH_DIR/authorized_keys"
        REAL_AK=""
        if [ -L "$AUTH_KEYS" ]; then
          RESOLVED_AK=$(readlink -f "$AUTH_KEYS" 2>/dev/null || true)
          case "$RESOLVED_AK" in
            /etc/pve/priv/authorized_keys)
              if [ "$(id -u)" != "0" ] || [ ! -f "$RESOLVED_AK" ] || [ -L "$RESOLVED_AK" ]; then
                echo "GM_ERR_SYMLINK_AUTH_KEYS" >&2
                exit 24
              fi
              REAL_AK="$RESOLVED_AK"
              ;;
            "$HOME_DIR"/*)
              if [ ! -f "$RESOLVED_AK" ] || [ -L "$RESOLVED_AK" ]; then
                echo "GM_ERR_SYMLINK_AUTH_KEYS" >&2
                exit 24
              fi
              REAL_AK="$RESOLVED_AK"
              ;;
            *)
              echo "GM_ERR_SYMLINK_AUTH_KEYS" >&2
              exit 24
              ;;
          esac
        else
          touch "$AUTH_KEYS"
          chmod 600 "$AUTH_KEYS"
        fi
        SOURCE_AK="${REAL_AK:-$AUTH_KEYS}"
        TMP_AK="$SSH_DIR/.gm-ak.tmp.$$"
        NEW_PUB='\#(newPubBase64)'

        awk -v pub="$NEW_PUB" '
          index($0, pub) > 0 && index($0, "glassmonitor-se") > 0 { next }
          { lines[++n] = $0 }
          END {
            while (n > 0 && lines[n] ~ /^[ \t]*$/) n--
            for (i = 1; i <= n; i++) print lines[i]
            if (n > 0) print ""
          }
        ' "$SOURCE_AK" > "$TMP_AK"
        printf '%s' '\#(authorizedKeysLineBase64)' | base64 -d >> "$TMP_AK"
        chmod 600 "$TMP_AK"
        if [ -n "$REAL_AK" ]; then
          cat "$TMP_AK" > "$REAL_AK"
          chmod 600 "$REAL_AK" 2>/dev/null || true
          rm -f "$TMP_AK"
        else
          mv -f "$TMP_AK" "$AUTH_KEYS"
        fi
        printf 'GM_PROVISION_OK=%s\n' "$SOURCE_AK"
        """#
    }

    static func buildRemoteRetireOldSEKeyShell(oldSEPubBase64: String) -> String {
        guard SSHInputValidator.isSafePublicKeyBase64(oldSEPubBase64) else { return "true" }
        return #"""
        set -eu
        umask 077
        HOME_DIR="${HOME:-$(pwd -P)}"
        SSH_DIR="$HOME_DIR/.ssh"
        AUTH_KEYS="$SSH_DIR/authorized_keys"
        REAL_AK=""
        if [ -L "$AUTH_KEYS" ]; then
          RESOLVED_AK=$(readlink -f "$AUTH_KEYS" 2>/dev/null || true)
          case "$RESOLVED_AK" in
            /etc/pve/priv/authorized_keys)
              if [ "$(id -u)" = "0" ] && [ -f "$RESOLVED_AK" ] && [ ! -L "$RESOLVED_AK" ]; then
                REAL_AK="$RESOLVED_AK"
              fi
              ;;
            "$HOME_DIR"/*)
              if [ -f "$RESOLVED_AK" ] && [ ! -L "$RESOLVED_AK" ]; then
                REAL_AK="$RESOLVED_AK"
              fi
              ;;
          esac
        fi
        SOURCE_AK="${REAL_AK:-$AUTH_KEYS}"
        if [ -f "$SOURCE_AK" ] && { [ -n "$REAL_AK" ] || [ ! -L "$AUTH_KEYS" ]; }; then
          TMP_AK="$SSH_DIR/.gm-retire.tmp.$$"
          awk -v pub='\#(oldSEPubBase64)' '
            index($0, pub) > 0 && index($0, "glassmonitor-se") > 0 { next }
            { lines[++n] = $0 }
            END {
              while (n > 0 && lines[n] ~ /^[ \t]*$/) n--
              prev_blank = 1
              for (i = 1; i <= n; i++) {
                is_blank = (lines[i] ~ /^[ \t]*$/)
                if (is_blank && prev_blank) continue
                print lines[i]
                prev_blank = is_blank
              }
            }
          ' "$SOURCE_AK" > "$TMP_AK"
          chmod 600 "$TMP_AK"
          if [ -n "$REAL_AK" ]; then
            cat "$TMP_AK" > "$REAL_AK"
            chmod 600 "$REAL_AK" 2>/dev/null || true
            rm -f "$TMP_AK"
          else
            mv -f "$TMP_AK" "$AUTH_KEYS"
          fi
          if ! grep -q "glassmonitor-probe.sh" "$SOURCE_AK" 2>/dev/null; then
            if [ -f "$SSH_DIR/glassmonitor-probe.sh" ] && [ ! -L "$SSH_DIR/glassmonitor-probe.sh" ]; then
              rm -f "$SSH_DIR/glassmonitor-probe.sh"
            fi
          fi
        fi
        printf 'GM_RETIRE_OK\n'
        """#
    }

    private static func parseProvisionedPath(from stdout: String) -> String? {
        for line in stdout.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("GM_PROVISION_OK=") {
                let path = String(trimmed.dropFirst("GM_PROVISION_OK=".count))
                if path.hasPrefix("/") { return path }
            }
        }
        return nil
    }

    private static func runBootstrapOverUserSSH(
        server: ServerConfig,
        remoteScript: String,
        expectProvisionMarker: Bool = true
    ) async throws -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var env: [String: String] = [
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
            "HOME": home,
            "SSH_ASKPASS_REQUIRE": "never",
        ]
        if let sysSock = ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"], !sysSock.isEmpty {
            env["SSH_AUTH_SOCK"] = sysSock
        }

        // Uses user's ~/.ssh/config (including IdentityAgent / ProxyJump) strictly for this one-time
        // upload of the new Secure Enclave restricted public key, without ever reading or copying user private keys!
        var args: [String] = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=15",
            "-o", "ConnectionAttempts=1",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "PermitLocalCommand=no",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-T",
        ]
        if let port = server.port, (1...65535).contains(port) {
            args.append(contentsOf: ["-p", "\(port)"])
        }
        if let user = server.username?.trimmingCharacters(in: .whitespacesAndNewlines),
           !user.isEmpty,
           SSHInputValidator.isSafeUsername(user) {
            args.append(contentsOf: ["-l", user])
        }
        if let idFile = server.identityFile?.trimmingCharacters(in: .whitespacesAndNewlines),
           !idFile.isEmpty {
            args.append(contentsOf: ["-i", (idFile as NSString).expandingTildeInPath])
        }
        args.append(contentsOf: ["--", server.sshHost.trimmingCharacters(in: .whitespacesAndNewlines), "sh -s"])

        let out = await BoundedProcessRunner.runAsync(
            executable: "/usr/bin/ssh",
            arguments: args,
            env: env,
            stdinData: Data(remoteScript.utf8),
            timeoutSeconds: 45
        )
        guard out.exitCode == 0 else {
            let err = out.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw PrivateSSHAgentError.provisionFailed(
                err.isEmpty ? "通过本机既有 SSH 登录上传受限公钥失败 (exit \(out.exitCode))" : err
            )
        }
        if !expectProvisionMarker { return "OK" }
        guard let path = parseProvisionedPath(from: out.stdout) else {
            throw PrivateSSHAgentError.provisionFailed("当前登录密钥可能已被远端限制执行安装命令，未收到 GM_PROVISION_OK 确认")
        }
        return path
    }
}

// MARK: - `~/.ssh/config` & `known_hosts` Host Discovery (Zero Private Key Copying)

public struct DiscoveredSSHHostCandidate: Identifiable, Sendable {
    public var id: String { server.id }
    public let server: ServerConfig
    public let detectedKeyName: String?
    public let detectedFingerprints: [TrustedHostFingerprint]
    public var detectedFingerprint: TrustedHostFingerprint? { detectedFingerprints.first }
}

public enum SSHKeyMigrator {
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
                let expandedCandidates: [String]
                if path.contains("*") || path.contains("?") {
                    var gt = glob_t()
                    let rc = path.withCString { glob($0, 0, nil, &gt) }
                    defer { globfree(&gt) }
                    if rc == 0, let pathv = gt.gl_pathv {
                        expandedCandidates = (0..<Int(gt.gl_matchc)).compactMap { pathv[$0].map { String(cString: $0) } }
                    } else {
                        expandedCandidates = []
                    }
                } else {
                    expandedCandidates = [path]
                }
                for candidatePath in expandedCandidates {
                    let canonical = URL(fileURLWithPath: candidatePath).standardizedFileURL.path
                    let url = URL(fileURLWithPath: canonical)
                    if FileManager.default.fileExists(atPath: canonical),
                       let rv = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
                       rv.isRegularFile == true,
                       rv.isSymbolicLink != true,
                       let size = rv.fileSize,
                       size >= 32 && size <= 65_536 {
                        foundKeyPath = canonical
                        break
                    }
                }
                if foundKeyPath != nil { break }
            }
            // Note: we keep `identityFile` unset on the saved ServerConfig so runtime monitoring
            // strictly uses the newly generated Secure Enclave P-384 hardware key!
            srv.identityFile = nil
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
}
