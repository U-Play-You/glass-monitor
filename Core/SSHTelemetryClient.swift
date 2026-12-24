import Foundation
import Network

private final class OnceResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var completed = false

    func tryComplete() -> Bool {
        lock.withLock {
            if completed { return false }
            completed = true
            return true
        }
    }
}

public struct SSHProbeResult: Sendable {
    public let metrics: ServerMetrics
    public let summary: String
}

public struct ResolvedSSHEndpoint: Sendable {
    public let hostname: String
    public let port: Int
    public let hostKeyAlias: String?
    public let effectiveUser: String?

    public var isHostKeyAlias: Bool {
        if let a = hostKeyAlias, !a.isEmpty { return true }
        return false
    }

    public var hostKeyLookupTarget: String {
        if let alias = hostKeyAlias, !alias.isEmpty { return alias }
        return hostname
    }
}

public final class SSHTelemetryClient: @unchecked Sendable {
    public static let shared = SSHTelemetryClient()

    private init() {}

    public func invalidateEndpointCache() {}

    public func fetchSnapshot(
        servers: [ServerConfig],
        settings: AppSettings,
        refreshCount: Int
    ) async -> MonitorSnapshot {
        let activeServers = servers.filter(\.enabled)
        if activeServers.isEmpty {
            // R-03: Always shut down private ssh-agent when all servers are disabled!
            PrivateSSHAgent.shared.shutdown()
            return DemoSnapshotFactory.makeDemoSnapshot(refreshCount: refreshCount)
        }

        let agentActivity = PrivateSSHAgent.shared.beginActivity()
        defer { agentActivity.release() }

        let neededKeyIds = Set(activeServers.compactMap(\.managedKeyId).filter { !$0.isEmpty })
        let agentSyncOutcome: (globalError: String?, failedByKeyId: [String: String]) = {
            do {
                let failed = try PrivateSSHAgent.shared.syncActiveKeys(activeKeyIds: neededKeyIds)
                return (nil, failed)
            } catch {
                return (error.localizedDescription, [:])
            }
        }()

        let knownHostsResult: Result<(url: URL, verifiedFingerprints: [TrustedHostFingerprint]), Error>
        do {
            knownHostsResult = .success(try MonitorDatabase.shared.writeControlledKnownHostsFile())
        } catch {
            knownHostsResult = .failure(error)
        }

        let verifiedFPs = try? knownHostsResult.get().verifiedFingerprints
        let managedConfigResult: Result<URL, Error>
        do {
            managedConfigResult = .success(try MonitorDatabase.shared.writeManagedSSHConfigFile(
                for: activeServers,
                verifiedFingerprints: verifiedFPs
            ))
        } catch {
            managedConfigResult = .failure(error)
        }

        let results: [(Int, ServerMetrics)] = await withTaskGroup(of: (Int, ServerMetrics).self) { group in
            for (idx, server) in activeServers.enumerated() {
                group.addTask {
                    if Task.isCancelled || VaultCrypto.shared.isVaultLocked {
                        return (idx, self.offlineMetrics(server: server, settings: settings, latencyMs: nil, error: "已锁定或取消"))
                    }
                    if let keyId = server.managedKeyId, !keyId.isEmpty,
                       let syncErr = agentSyncOutcome.globalError ?? agentSyncOutcome.failedByKeyId[keyId] {
                        return (idx, self.offlineMetrics(server: server, settings: settings, latencyMs: nil, error: syncErr))
                    }
                    let m = await self.probeServer(
                        server,
                        settings: settings,
                        knownHostsResult: knownHostsResult,
                        managedConfigResult: managedConfigResult,
                        recordMetrics: true
                    )
                    return (idx, m)
                }
            }
            var collected: [(Int, ServerMetrics)] = []
            for await item in group { collected.append(item) }
            return collected.sorted { $0.0 < $1.0 }
        }

        let nodes = results.map(\.1)
        let quotas = buildQuotaSummaries(servers: activeServers, nodes: nodes)

        let snapshot = MonitorSnapshot(
            nodes: nodes,
            quotas: quotas,
            updatedAt: Date(),
            isDemo: false,
            refreshCount: refreshCount
        )
        MonitorDatabase.shared.saveCachedSnapshot(snapshot)
        return snapshot
    }

    /// Independent read-only connection test: never records metrics,
    /// and cleans up any temporarily loaded key that isn't referenced by an enabled server (R-03).
    public func testConnection(server: ServerConfig, settings: AppSettings) async -> SSHProbeResult {
        let agentActivity = PrivateSSHAgent.shared.beginActivity(pinnedKeyId: server.managedKeyId)
        defer {
            agentActivity.release()
            let activeKeyIds = Set(
                MonitorDatabase.shared.loadServers()
                    .filter(\.enabled)
                    .compactMap(\.managedKeyId)
                    .filter { !$0.isEmpty }
            )
            PrivateSSHAgent.shared.resyncIfBusy(activeKeyIds: activeKeyIds)
        }

        if let keyId = server.managedKeyId, !keyId.isEmpty {
            do {
                _ = try PrivateSSHAgent.shared.ensureSingleKeyLoaded(keyId: keyId)
            } catch {
                let m = offlineMetrics(server: server, settings: settings, latencyMs: nil, error: error.localizedDescription)
                return SSHProbeResult(metrics: m, summary: "连接失败：\(error.localizedDescription)")
            }
        }

        let knownHostsResult: Result<(url: URL, verifiedFingerprints: [TrustedHostFingerprint]), Error>
        do {
            knownHostsResult = .success(try MonitorDatabase.shared.writeControlledKnownHostsFile())
        } catch {
            knownHostsResult = .failure(error)
        }

        let verifiedFPs = try? knownHostsResult.get().verifiedFingerprints
        let tempCfgURL = SecureFS.agentRuntimeDirectory
            .appendingPathComponent("test-sshcfg-\(VaultCrypto.shortHexHash(UUID().uuidString, bytes: 4))")
        defer { try? FileManager.default.removeItem(at: tempCfgURL) }
        let managedConfigResult: Result<URL, Error>
        do {
            managedConfigResult = .success(try MonitorDatabase.shared.writeManagedSSHConfigFile(
                for: [server],
                to: tempCfgURL,
                verifiedFingerprints: verifiedFPs
            ))
        } catch {
            managedConfigResult = .failure(error)
        }

        let m = await probeServer(
            server,
            settings: settings,
            knownHostsResult: knownHostsResult,
            managedConfigResult: managedConfigResult,
            recordMetrics: false
        )
        if m.status == .online {
            var parts: [String] = []
            parts.append("CPU \(MonitorFormatters.percent(m.cpuPercent))")
            if let mem = m.memPercent { parts.append("MEM \(MonitorFormatters.percent(mem))") }
            if let t = m.tempCelsius { parts.append(MonitorFormatters.temp(t)) }
            if let ms = m.latencyMs { parts.append(MonitorFormatters.latency(ms)) }
            parts.append("up \(MonitorFormatters.uptime(m.uptimeSeconds))")
            return SSHProbeResult(metrics: m, summary: "连接成功（独立验证）· " + parts.joined(separator: " · "))
        } else {
            return SSHProbeResult(metrics: m, summary: "连接失败：\(m.errorMessage ?? "SSH 超时或认证失败")")
        }
    }

    /// Resolves SSH endpoint purely from SQLite-persisted fields (zero runtime `~/.ssh/config` access).
    public func resolveEndpoint(for server: ServerConfig, isolateSSHConfig: Bool = true) async -> ResolvedSSHEndpoint {
        ResolvedSSHEndpoint(
            hostname: server.effectiveHostname,
            port: (server.port.map { (1...65535).contains($0) ? $0 : 22 }) ?? 22,
            hostKeyAlias: server.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? server.hostKeyAlias : nil,
            effectiveUser: server.username?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? server.username : nil
        )
    }

    // MARK: - Single Server Probe

    private func probeServer(
        _ server: ServerConfig,
        settings: AppSettings,
        knownHostsResult: Result<(url: URL, verifiedFingerprints: [TrustedHostFingerprint]), Error>,
        managedConfigResult: Result<URL, Error>,
        recordMetrics: Bool
    ) async -> ServerMetrics {
        guard SSHInputValidator.isSafeHostOrAlias(server.effectiveHostname) else {
            return offlineMetrics(server: server, settings: settings, latencyMs: nil, error: "SSH 主机格式不合法")
        }
        if let u = server.username, !u.isEmpty, !SSHInputValidator.isSafeUsername(u) {
            return offlineMetrics(server: server, settings: settings, latencyMs: nil, error: "SSH 用户名格式不合法")
        }
        if let iface = server.networkInterface, !iface.isEmpty, !SSHInputValidator.isSafeInterfaceName(iface) {
            return offlineMetrics(server: server, settings: settings, latencyMs: nil, error: "指定网卡名称不合法")
        }

        let resolved = await resolveEndpoint(for: server)
        let probePort = UInt16(clamping: server.probePort ?? resolved.port)

        async let latencyTask: Double? = server.showTemperature
            ? nil
            : measureLatencyMs(host: resolved.hostname, port: probePort)

        let baseline = recordMetrics ? MonitorDatabase.shared.loadBaseline(serverId: server.id) : nil
        let now = Date()
        let useFastDelta: Bool = {
            guard recordMetrics, let b = baseline, b.lastCpuTotal > 0 else { return false }
            let elapsed = now.timeIntervalSince(b.lastSampleAt)
            return elapsed >= 2.0 && elapsed <= 60.0
        }()

        let sshResult = await runSSHMetricsCommand(
            server: server,
            resolved: resolved,
            settings: settings,
            knownHostsResult: knownHostsResult,
            managedConfigResult: managedConfigResult,
            fastSingleSample: useFastDelta
        )
        let latencyMs = await latencyTask

        switch sshResult {
        case .success(let parsed):
            let sampleNow = Date()
            let cpuPercent: Double
            let rxBps: Double
            let txBps: Double

            if parsed.isSingleSample, let b = baseline {
                let elapsed = max(1.0, sampleNow.timeIntervalSince(b.lastSampleAt))
                let dTot = max(0, parsed.cpuTotal2 - b.lastCpuTotal)
                let dIdle = max(0, parsed.cpuIdle2 - b.lastCpuIdle)
                cpuPercent = dTot > 0 ? min(max((1.0 - dIdle / dTot) * 100.0, 0), 100) : 0
                rxBps = parsed.rxBytesTotal >= b.lastRxBytes ? min(Double(parsed.rxBytesTotal - b.lastRxBytes) / elapsed, 1e12) : 0
                txBps = parsed.txBytesTotal >= b.lastTxBytes ? min(Double(parsed.txBytesTotal - b.lastTxBytes) / elapsed, 1e12) : 0
            } else {
                cpuPercent = parsed.cpuPercent
                rxBps = parsed.rxBytesPerSec
                txBps = parsed.txBytesPerSec
            }

            let cycleGB: Double
            if recordMetrics {
                cycleGB = MonitorDatabase.shared.recordSampleAndEstimateCycleGB(
                    serverId: server.id,
                    txBytes: parsed.txBytesTotal,
                    rxBytes: parsed.rxBytesTotal,
                    cpuTotal: parsed.cpuTotal2,
                    cpuIdle: parsed.cpuIdle2,
                    resetDay: server.billingResetDay,
                    mode: settings.trafficMode,
                    now: sampleNow
                )
            } else {
                cycleGB = MonitorDatabase.shared.queryCycleTrafficGB(
                    serverId: server.id,
                    resetDay: server.billingResetDay,
                    mode: settings.trafficMode
                )
            }

            return ServerMetrics(
                id: server.id,
                name: server.name,
                shortName: server.name,
                sshHost: server.sshHost,
                status: .online,
                cpuPercent: cpuPercent,
                memPercent: parsed.memPercent,
                uploadBytesPerSec: txBps,
                downloadBytesPerSec: rxBps,
                uptimeSeconds: parsed.uptimeSeconds,
                cycleTrafficGB: cycleGB,
                quotaLimitGB: nil,
                billingResetDay: server.billingResetDay,
                latencyMs: latencyMs,
                tempCelsius: server.showTemperature ? parsed.tempCelsius : nil,
                isCore: server.isCore,
                errorMessage: nil
            )

        case .failure(let err):
            return offlineMetrics(server: server, settings: settings, latencyMs: latencyMs, error: err.message)
        }
    }

    private func offlineMetrics(
        server: ServerConfig,
        settings: AppSettings,
        latencyMs: Double?,
        error: String
    ) -> ServerMetrics {
        let cycleGB = MonitorDatabase.shared.queryCycleTrafficGB(
            serverId: server.id,
            resetDay: server.billingResetDay,
            mode: settings.trafficMode
        )
        return ServerMetrics(
            id: server.id,
            name: server.name,
            shortName: server.name,
            sshHost: server.sshHost,
            status: .offline,
            cpuPercent: 0,
            memPercent: nil,
            uploadBytesPerSec: 0,
            downloadBytesPerSec: 0,
            uptimeSeconds: 0,
            cycleTrafficGB: cycleGB,
            quotaLimitGB: nil,
            billingResetDay: server.billingResetDay,
            latencyMs: latencyMs,
            tempCelsius: nil,
            isCore: server.isCore,
            errorMessage: error
        )
    }

    private func buildQuotaSummaries(servers: [ServerConfig], nodes: [ServerMetrics]) -> [QuotaSummary] {
        servers.compactMap { cfg in
            guard cfg.showQuotaRing,
                  let lim = cfg.monthlyQuotaGB, lim.isFinite, lim > 0,
                  let node = nodes.first(where: { $0.id == cfg.id }) else { return nil }
            return QuotaSummary(
                id: cfg.id,
                label: "\(cfg.name) 流量配额",
                shortLabel: "\(cfg.name) (\(cfg.billingResetDay)日)",
                usedGB: node.cycleTrafficGB,
                limitGB: lim
            )
        }
    }

    // MARK: - Remote POSIX Probe Command

    private struct ParsedMetrics {
        let isSingleSample: Bool
        let cpuPercent: Double
        let cpuTotal2: Double
        let cpuIdle2: Double
        let memPercent: Double?
        let rxBytesPerSec: Double
        let txBytesPerSec: Double
        let rxBytesTotal: UInt64
        let txBytesTotal: UInt64
        let uptimeSeconds: TimeInterval
        let tempCelsius: Double?
    }

    private struct SSHError: Error {
        let message: String
    }

    private func buildRemoteScript(fastSingleSample: Bool) -> String {
        let dualBlock: String = fastSingleSample ? "" : """
        sleep 0.25 2>/dev/null || sleep 1
        echo ===GM2===
        head -n 1 /proc/stat /proc/uptime 2>/dev/null
        head -n 512 /proc/net/dev /dev/null 2>/dev/null
        """
        return """
        PATH=/usr/bin:/bin:/run/current-system/sw/bin:${PATH:-}
        head -n 1 /proc/stat /proc/uptime 2>/dev/null
        head -n 512 /proc/net/dev /dev/null 2>/dev/null
        \(dualBlock)
        echo ===GM3===
        head -n 40 /proc/uptime /proc/meminfo /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp1_input /sys/class/thermal/thermal_zone0/temp 2>/dev/null
        :
        """
    }

    private func runSSHMetricsCommand(
        server: ServerConfig,
        resolved: ResolvedSSHEndpoint,
        settings: AppSettings,
        knownHostsResult: Result<(url: URL, verifiedFingerprints: [TrustedHostFingerprint]), Error>,
        managedConfigResult: Result<URL, Error>,
        fastSingleSample: Bool
    ) async -> Result<ParsedMetrics, SSHError> {
        let timeoutSec = max(3, min(settings.sshTimeoutSeconds, 30))

        let managedCfgURL: URL
        switch managedConfigResult {
        case .failure(let err):
            return .failure(SSHError(message: "受控 ssh_config 生成失败：\(err.localizedDescription)"))
        case .success(let url):
            managedCfgURL = url
        }

        // Always isolate runtime SSH using the app-managed ssh_config generated from SQLite!
        var args: [String] = [
            "-F", managedCfgURL.path,
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=\(timeoutSec)",
            "-o", "ConnectionAttempts=1",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "PermitLocalCommand=no",
            "-o", "UpdateHostKeys=no",
            "-o", "VerifyHostKeyDNS=no",
            "-o", "KnownHostsCommand=none",
            "-o", "HashKnownHosts=no",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-T",
        ]

        var tofuTempKnownHostsURL: URL? = nil
        let existingVerifiedFPs: [TrustedHostFingerprint]
        switch knownHostsResult {
        case .failure(let err):
            return .failure(SSHError(message: "受控指纹库不可用（已拒绝连接）：\(err.localizedDescription)"))
        case .success(let kh):
            existingVerifiedFPs = kh.verifiedFingerprints
            if settings.strictHostKeyChecking {
                let targetHost = resolved.hostKeyLookupTarget
                let matched = kh.verifiedFingerprints.contains { fp in
                    if resolved.isHostKeyAlias {
                        return fp.host == targetHost && (fp.isHostKeyAlias || fp.port == 22)
                    }
                    return fp.host == targetHost && fp.port == resolved.port && !fp.isHostKeyAlias
                }
                guard matched else {
                    return .failure(SSHError(message: "主机指纹尚未入库信任（\(targetHost):\(resolved.port)）"))
                }
                args.append(contentsOf: ["-o", "UserKnownHostsFile=\(kh.url.path)"])
                args.append(contentsOf: ["-o", "StrictHostKeyChecking=yes"])
            } else {
                let tofuFile = SecureFS.agentRuntimeDirectory
                    .appendingPathComponent("tofu-\(VaultCrypto.shortHexHash(UUID().uuidString, bytes: 4))")
                do {
                    _ = try MonitorDatabase.shared.writeControlledKnownHostsFile(to: tofuFile)
                    tofuTempKnownHostsURL = tofuFile
                    args.append(contentsOf: ["-o", "UserKnownHostsFile=\(tofuFile.path)"])
                    args.append(contentsOf: ["-o", "StrictHostKeyChecking=accept-new"])
                } catch {
                    return .failure(SSHError(message: "TOFU 临时指纹文件创建失败：\(error.localizedDescription)"))
                }
            }
        }
        defer {
            if let tmp = tofuTempKnownHostsURL {
                try? FileManager.default.removeItem(at: tmp)
            }
        }

        args.append(contentsOf: ["-o", "ControlMaster=no", "-o", "ControlPath=none"])

        var env: [String: String] = [
            "PATH": "/usr/bin:/bin",
            "HOME": FileManager.default.homeDirectoryForCurrentUser.path,
            "SSH_ASKPASS_REQUIRE": "never",
        ]

        if let keyId = server.managedKeyId, !keyId.isEmpty {
            do {
                let loaded = try PrivateSSHAgent.shared.ensureSingleKeyLoaded(keyId: keyId)
                env["SSH_AUTH_SOCK"] = loaded.socketPath
                args.append(contentsOf: [
                    "-o", "IdentitiesOnly=yes",
                    "-i", loaded.pubSelectorURL.path,
                ])
            } catch {
                return .failure(SSHError(message: "托管私钥加载失败：\(error.localizedDescription)"))
            }
        } else if let idFile = server.identityFile?.trimmingCharacters(in: .whitespacesAndNewlines), !idFile.isEmpty {
            let expanded = (idFile as NSString).expandingTildeInPath
            args.append(contentsOf: [
                "-o", "IdentityAgent=none",
                "-o", "IdentitiesOnly=yes",
                "-o", "UseKeychain=yes",
                "-i", expanded,
            ])
        } else {
            args.append(contentsOf: ["-o", "IdentityAgent=none"])
        }

        // Target the sanitized stanza in our app-managed ssh_config (`Host gm-<id>`).
        args.append(contentsOf: ["--", server.managedHostAlias, fastSingleSample ? "sh -s -- fast" : "sh -s"])

        let script = buildRemoteScript(fastSingleSample: fastSingleSample)
        let output = await BoundedProcessRunner.runAsync(
            executable: "/usr/bin/ssh",
            arguments: args,
            env: env,
            stdinData: Data(script.utf8),
            timeoutSeconds: TimeInterval(timeoutSec + 4),
            maxStdoutBytes: 262_144,
            maxStderrBytes: 65_536
        )

        guard output.exitCode == 0 else {
            let errText = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(SSHError(message: errText.isEmpty ? "exit \(output.exitCode)" : errText))
        }

        // Persist newly accepted TOFU host keys with strict error reporting (R-05)
        if let tofuFile = tofuTempKnownHostsURL {
            do {
                try persistNewTOFUKeys(
                    from: tofuFile,
                    existing: existingVerifiedFPs,
                    resolved: resolved
                )
            } catch {
                return .failure(SSHError(message: "TOFU 主机指纹持久化失败：\(error.localizedDescription)"))
            }
        }

        guard let parsed = parseProbeOutput(output.stdout, preferredInterface: server.networkInterface) else {
            return .failure(SSHError(message: "无法解析远端 /proc 输出（仅支持 Linux 主机）"))
        }
        return .success(parsed)
    }

    private func persistNewTOFUKeys(
        from fileURL: URL,
        existing: [TrustedHostFingerprint],
        resolved: ResolvedSSHEndpoint
    ) throws {
        let text = try String(contentsOf: fileURL, encoding: .utf8)
        let existingKeys = Set(existing.map { "\($0.host)|\($0.port)|\($0.isHostKeyAlias ? 1 : 0)|\($0.keyType)|\($0.publicKey)" })

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("|") {
                throw MonitorDBError.integrityCheckFailed("检测到意外的哈希 known_hosts 记录（HashKnownHosts 未生效）")
            }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 3 else { continue }
            let hostToken = String(parts[0]).split(separator: ",").first.map(String.init) ?? ""
            let keyType = String(parts[1])
            let pubB64 = String(parts[2])

            let host: String
            let port: Int
            let isAlias: Bool
            if hostToken.hasPrefix("["), let closeBracket = hostToken.firstIndex(of: "]") {
                host = String(hostToken[hostToken.index(after: hostToken.startIndex)..<closeBracket])
                let after = hostToken[hostToken.index(after: closeBracket)...]
                port = after.hasPrefix(":") ? (Int(after.dropFirst()) ?? resolved.port) : resolved.port
                isAlias = false
            } else {
                host = hostToken
                isAlias = resolved.isHostKeyAlias && (hostToken == resolved.hostKeyAlias)
                port = isAlias ? resolved.port : 22
            }

            let sig = "\(host)|\(port)|\(isAlias ? 1 : 0)|\(keyType)|\(pubB64)"
            if existingKeys.contains(sig) { continue }

            guard SSHInputValidator.isSafeHostOrAlias(host),
                  (1...65535).contains(port),
                  SSHInputValidator.isSafeKeyType(keyType),
                  SSHInputValidator.isSupportedHostKeyType(keyType),
                  SSHInputValidator.isSafePublicKeyBase64(pubB64),
                  let sha = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pubB64)") else {
                throw MonitorDBError.integrityCheckFailed("TOFU 记录包含非法或不受支持的主机公钥格式")
            }

            let fp = TrustedHostFingerprint(
                host: host,
                port: port,
                isHostKeyAlias: isAlias,
                keyType: keyType,
                publicKey: pubB64,
                fingerprintSHA256: sha,
                trustOrigin: .tofuObserved
            )
            try MonitorDatabase.shared.insertTOFUHostFingerprintIfAbsent(fp)
        }
    }

    // MARK: - Strict Remote Output Parser (M-14)

    private func parseExactTwoDoubles(_ raw: String?) -> (Double, Double)? {
        guard let raw else { return nil }
        let tokens = raw.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard tokens.count == 2,
              let a = Double(tokens[0]), a.isFinite, a >= 0,
              let b = Double(tokens[1]), b.isFinite, b >= 0 else {
            return nil
        }
        return (a, b)
    }

    private func parseExactTwoUInt64(_ raw: String?) -> (UInt64, UInt64)? {
        guard let raw else { return nil }
        let tokens = raw.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard tokens.count == 2,
              let a = UInt64(tokens[0]),
              let b = UInt64(tokens[1]) else {
            return nil
        }
        return (a, b)
    }

    private func parseInterfaceCounters(_ raw: String?, interfaceName: String) -> (UInt64, UInt64)? {
        guard let raw else { return nil }
        for entry in raw.split(separator: ",") {
            let parts = entry.split(separator: ":")
            guard parts.count == 3 else { continue }
            if String(parts[0]) == interfaceName,
               let rx = UInt64(parts[1]),
               let tx = UInt64(parts[2]) {
                return (rx, tx)
            }
        }
        return (0, 0)
    }

    private func parseFirstDouble(_ content: String?) -> Double? {
        guard let tok = content?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
            .first,
              let v = Double(tok), v.isFinite, v >= 0 else {
            return nil
        }
        return v
    }

    private func parseHeadFiles(_ block: String) -> [String: String] {
        var files: [String: String] = [:]
        var currentPath: String? = nil
        var currentLines: [String] = []
        for rawLine in block.components(separatedBy: .newlines) {
            let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : rawLine
            if line.hasPrefix("==> ") && line.hasSuffix(" <=="), line.count > 8 {
                if let path = currentPath {
                    files[path] = currentLines.joined(separator: "\n")
                }
                let start = line.index(line.startIndex, offsetBy: 4)
                let end = line.index(line.endIndex, offsetBy: -4)
                currentPath = String(line[start..<end])
                currentLines.removeAll(keepingCapacity: true)
            } else if currentPath != nil {
                currentLines.append(line)
            }
        }
        if let path = currentPath {
            files[path] = currentLines.joined(separator: "\n")
        }
        return files
    }

    private func parseProcStatCPU(_ content: String?) -> (Double, Double)? {
        guard let content else { return nil }
        for line in content.components(separatedBy: .newlines) {
            guard line.hasPrefix("cpu ") || line.hasPrefix("cpu\t") else { continue }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard tokens.count >= 5 else { return nil }
            var total: Double = 0
            var values: [Double] = []
            values.reserveCapacity(tokens.count - 1)
            for tok in tokens.dropFirst() {
                guard let v = Double(tok), v.isFinite, v >= 0 else { return nil }
                values.append(v)
                total += v
            }
            let idle = values[3] + (values.count > 4 ? values[4] : 0)
            return (total, idle)
        }
        return nil
    }

    private func parseProcNetDev(_ content: String?, preferredInterface: String?) -> (UInt64, UInt64)? {
        guard let content else { return nil }
        let cleanPreferred: String? = {
            guard let p = preferredInterface?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !p.isEmpty,
                  SSHInputValidator.isSafeInterfaceName(p) else { return nil }
            return p
        }()
        let excludedPrefixes = [
            "docker", "veth", "br-", "virbr", "tun", "tap", "wg", "tailscale",
            "zt", "flannel", "cni", "kube", "fwbr", "fwpr", "fwln", "vmbr"
        ]
        var rxTotal: UInt64 = 0
        var txTotal: UInt64 = 0
        for line in content.components(separatedBy: .newlines) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let iface = line[..<colon].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !iface.isEmpty else { continue }
            if let target = cleanPreferred {
                if iface != target { continue }
            } else if iface == "lo" || excludedPrefixes.contains(where: { iface.hasPrefix($0) }) {
                continue
            }
            let cols = line[line.index(after: colon)...].split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 9,
                  let rx = UInt64(cols[0]),
                  let tx = UInt64(cols[8]) else { continue }
            rxTotal = rxTotal &+ rx
            txTotal = txTotal &+ tx
        }
        return (rxTotal, txTotal)
    }

    private func parseRawProcHeadOutput(_ raw: String, preferredInterface: String?) -> ParsedMetrics? {
        guard let gm3Range = raw.range(of: "===GM3===") else { return nil }
        let samplesPart = String(raw[..<gm3Range.lowerBound])
        let metaPart = String(raw[gm3Range.upperBound...])

        let isSingle: Bool
        let sec1Files: [String: String]
        let sec2Files: [String: String]
        if let gm2Range = samplesPart.range(of: "===GM2===") {
            isSingle = false
            sec1Files = parseHeadFiles(String(samplesPart[..<gm2Range.lowerBound]))
            sec2Files = parseHeadFiles(String(samplesPart[gm2Range.upperBound...]))
        } else {
            isSingle = true
            sec1Files = [:]
            sec2Files = parseHeadFiles(samplesPart)
        }

        guard let c2 = parseProcStatCPU(sec2Files["/proc/stat"]),
              let n2 = parseProcNetDev(sec2Files["/proc/net/dev"], preferredInterface: preferredInterface) else {
            return nil
        }

        var cpuPct = 0.0
        var rxBps = 0.0
        var txBps = 0.0
        if !isSingle {
            guard let c1 = parseProcStatCPU(sec1Files["/proc/stat"]),
                  let n1 = parseProcNetDev(sec1Files["/proc/net/dev"], preferredInterface: preferredInterface) else {
                return nil
            }
            let dt: Double = {
                if let u1 = parseFirstDouble(sec1Files["/proc/uptime"]),
                   let u2 = parseFirstDouble(sec2Files["/proc/uptime"]),
                   u2 > u1, (u2 - u1) >= 0.05, (u2 - u1) <= 15.0 {
                    return u2 - u1
                }
                return 0.25
            }()
            let dTot = max(0, c2.0 - c1.0)
            let dIdle = max(0, c2.1 - c1.1)
            cpuPct = dTot > 0 ? min(max((1.0 - dIdle / dTot) * 100.0, 0), 100) : 0
            rxBps = n2.0 >= n1.0 ? min(Double(n2.0 - n1.0) / dt, 1e12) : 0
            txBps = n2.1 >= n1.1 ? min(Double(n2.1 - n1.1) / dt, 1e12) : 0
        }

        let metaFiles = parseHeadFiles(metaPart)
        let rawUp = parseFirstDouble(metaFiles["/proc/uptime"] ?? sec2Files["/proc/uptime"]) ?? 0
        let uptimeSec = (rawUp.isFinite && rawUp >= 0 && rawUp < 3.15e9) ? rawUp : 0

        var memPct: Double? = nil
        if let memContent = metaFiles["/proc/meminfo"] {
            var memTotal: Double? = nil
            var memAvail: Double? = nil
            var memFree: Double? = nil
            var memBuffers: Double = 0
            var memCached: Double = 0
            for line in memContent.components(separatedBy: .newlines) {
                if line.hasPrefix("MemTotal:") {
                    memTotal = parseFirstDouble(String(line.dropFirst("MemTotal:".count)))
                } else if line.hasPrefix("MemAvailable:") {
                    memAvail = parseFirstDouble(String(line.dropFirst("MemAvailable:".count)))
                } else if line.hasPrefix("MemFree:") {
                    memFree = parseFirstDouble(String(line.dropFirst("MemFree:".count)))
                } else if line.hasPrefix("Buffers:") {
                    memBuffers = parseFirstDouble(String(line.dropFirst("Buffers:".count))) ?? 0
                } else if line.hasPrefix("Cached:") {
                    memCached = parseFirstDouble(String(line.dropFirst("Cached:".count))) ?? 0
                }
            }
            if let tot = memTotal, tot > 0 {
                let fallbackAvail = memFree.map { min(tot, $0 + memBuffers + memCached) }
                if let avail = memAvail ?? fallbackAvail {
                    let used = max(0, tot - avail)
                    memPct = min(max((used / tot) * 100.0, 0), 100)
                }
            }
        }

        let allowedSensors: Set<String> = [
            "k10temp", "coretemp", "zenpower", "x86_pkg_temp",
            "cpu_thermal", "soc_thermal", "cpu0_thermal", "bigcore0_thermal", "package_thermal"
        ]
        var rawTempVal: Double? = nil
        let hwmonNameKeys = metaFiles.keys
            .filter { $0.hasPrefix("/sys/class/hwmon/hwmon") && $0.hasSuffix("/name") }
            .sorted()
        for nameKey in hwmonNameKeys {
            let sensor = (metaFiles[nameKey] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard allowedSensors.contains(sensor) else { continue }
            let tempKey = String(nameKey.dropLast("/name".count)) + "/temp1_input"
            if let tv = parseFirstDouble(metaFiles[tempKey]), tv > 0 {
                rawTempVal = tv
                break
            }
        }
        if rawTempVal == nil,
           let tv = parseFirstDouble(metaFiles["/sys/class/thermal/thermal_zone0/temp"]), tv > 0 {
            rawTempVal = tv
        }
        var tempC: Double? = nil
        if let rt = rawTempVal {
            let c = rt > 200 ? (rt / 1000.0) : rt
            if c >= 5.0 && c <= 125.0 { tempC = c }
        }

        return ParsedMetrics(
            isSingleSample: isSingle,
            cpuPercent: cpuPct,
            cpuTotal2: c2.0,
            cpuIdle2: c2.1,
            memPercent: memPct,
            rxBytesPerSec: rxBps,
            txBytesPerSec: txBps,
            rxBytesTotal: n2.0,
            txBytesTotal: n2.1,
            uptimeSeconds: uptimeSec,
            tempCelsius: tempC
        )
    }

    private func parseProbeOutput(_ raw: String, preferredInterface: String? = nil) -> ParsedMetrics? {
        if raw.contains("===GM3===") || raw.contains("==> /proc/stat <==") {
            return parseRawProcHeadOutput(raw, preferredInterface: preferredInterface)
        }
        var kv: [String: String] = [:]
        for line in raw.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            guard let eq = trimmed.firstIndex(of: "=") else { continue }
            let key = String(trimmed[..<eq]).trimmingCharacters(in: .whitespaces)
            let val = String(trimmed[trimmed.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if kv[key] != nil { return nil } // Reject duplicate keys
            kv[key] = val
        }

        guard let mode = kv["MODE"], mode == "single" || mode == "dual" else { return nil }
        let isSingle = (mode == "single")
        let cleanPreferredIface: String? = {
            guard let p = preferredInterface?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !p.isEmpty,
                  SSHInputValidator.isSafeInterfaceName(p) else {
                return nil
            }
            return p
        }()

        guard let c2 = parseExactTwoDoubles(kv["C2"]) else {
            return nil
        }
        let n2: (UInt64, UInt64)
        if let iface = cleanPreferredIface, kv["IF2"] != nil,
           let perIface2 = parseInterfaceCounters(kv["IF2"], interfaceName: iface) {
            n2 = perIface2
        } else if let agg2 = parseExactTwoUInt64(kv["N2"]) {
            n2 = agg2
        } else {
            return nil
        }

        var cpuPct = 0.0
        var rxBps = 0.0
        var txBps = 0.0

        if !isSingle {
            guard let c1 = parseExactTwoDoubles(kv["C1"]) else {
                return nil
            }
            let n1: (UInt64, UInt64)
            if let iface = cleanPreferredIface, kv["IF1"] != nil,
               let perIface1 = parseInterfaceCounters(kv["IF1"], interfaceName: iface) {
                n1 = perIface1
            } else if let agg1 = parseExactTwoUInt64(kv["N1"]) {
                n1 = agg1
            } else {
                return nil
            }
            let dTot = max(0, c2.0 - c1.0)
            let dIdle = max(0, c2.1 - c1.1)
            cpuPct = dTot > 0 ? min(max((1.0 - dIdle / dTot) * 100.0, 0), 100) : 0
            rxBps = n2.0 >= n1.0 ? min(Double(n2.0 - n1.0) * 4.0, 1e12) : 0
            txBps = n2.1 >= n1.1 ? min(Double(n2.1 - n1.1) * 4.0, 1e12) : 0
        }

        let rawUp = Double(kv["UP"] ?? "") ?? 0
        let uptimeSec = (rawUp.isFinite && rawUp >= 0 && rawUp < 3.15e9) ? rawUp : 0

        var memPct: Double? = nil
        if let mem = parseExactTwoDoubles(kv["MEM"]), mem.0 > 0 {
            let used = max(0, mem.0 - mem.1)
            memPct = min(max((used / mem.0) * 100.0, 0), 100)
        }

        var tempC: Double? = nil
        if let rawTemp = Double(kv["TEMP"] ?? ""), rawTemp.isFinite, rawTemp > 0 {
            let c = rawTemp > 200 ? (rawTemp / 1000.0) : rawTemp
            if c >= 5.0 && c <= 125.0 { tempC = c }
        }

        return ParsedMetrics(
            isSingleSample: isSingle,
            cpuPercent: cpuPct,
            cpuTotal2: c2.0,
            cpuIdle2: c2.1,
            memPercent: memPct,
            rxBytesPerSec: rxBps,
            txBytesPerSec: txBps,
            rxBytesTotal: n2.0,
            txBytesTotal: n2.1,
            uptimeSeconds: uptimeSec,
            tempCelsius: tempC
        )
    }

    // MARK: - 3-Packet Averaged ICMP Ping Latency (with 3x Direct TCP Fallback when ICMP is Blocked)

    private func measureLatencyMs(host: String, port: UInt16) async -> Double? {
        if let icmpMs = await measureAveragePingMs(host: host, count: 3) {
            return icmpMs
        }
        return await measureAverageDirectTCPMs(host: host, port: port, count: 3, timeout: 1.5)
    }

    private func measureAveragePingMs(host: String, count: Int = 3) async -> Double? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SSHInputValidator.isSafeHostOrAlias(trimmed) else { return nil }
        let safeCount = max(1, min(count, 5))
        let isIPv6 = trimmed.contains(":")
        let executable = isIPv6 ? "/sbin/ping6" : "/sbin/ping"
        let arguments: [String] = isIPv6
            ? ["-n", "-c", "\(safeCount)", "-i", "0.35", "--", trimmed]
            : ["-n", "-c", "\(safeCount)", "-i", "0.35", "-W", "1200", "-t", "3", "--", trimmed]

        let out = await BoundedProcessRunner.runAsync(
            executable: executable,
            arguments: arguments,
            env: ["PATH": "/sbin:/usr/bin:/bin"],
            timeoutSeconds: 3.5,
            maxStdoutBytes: 16_384,
            maxStderrBytes: 4_096
        )
        return Self.parseAveragePingMs(out.stdout)
    }

    private func measureAverageDirectTCPMs(host: String, port: UInt16, count: Int = 3, timeout: TimeInterval = 1.5) async -> Double? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SSHInputValidator.isSafeHostOrAlias(trimmed),
              let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let safeCount = max(1, min(count, 5))
        var samples: [Double] = []
        for _ in 0..<safeCount {
            if let ms = await measureSingleDirectTCPMs(host: trimmed, port: nwPort, timeout: timeout) {
                samples.append(ms)
            }
        }
        guard !samples.isEmpty else { return nil }
        let avg = samples.reduce(0, +) / Double(samples.count)
        return (avg.isFinite && avg >= 0 && avg < 60_000) ? avg : nil
    }

    private func measureSingleDirectTCPMs(host: String, port: NWEndpoint.Port, timeout: TimeInterval) async -> Double? {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "com.glassmonitor.tcpping.\(host).\(port.rawValue)")
            let params = NWParameters.tcp
            params.preferNoProxies = true
            let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: params)
            let gate = OnceResumeGate()
            let startedAt = CFAbsoluteTimeGetCurrent()

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if gate.tryComplete() {
                        let elapsedMs = (CFAbsoluteTimeGetCurrent() - startedAt) * 1000.0
                        conn.cancel()
                        continuation.resume(returning: elapsedMs.isFinite ? elapsedMs : nil)
                    }
                case .failed, .cancelled:
                    if gate.tryComplete() {
                        conn.cancel()
                        continuation.resume(returning: nil)
                    }
                default:
                    break
                }
            }

            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                if gate.tryComplete() {
                    conn.cancel()
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private static func parseAveragePingMs(_ output: String) -> Double? {
        var perPacketSamples: [Double] = []
        for rawLine in output.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }

            // Summary line: "round-trip min/avg/max/stddev = 10.954/18.541/24.646/5.687 ms"
            if line.contains("round-trip"), let eqIdx = line.firstIndex(of: "=") {
                let rhs = line[line.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
                let statsToken = rhs.split(separator: " ").first.map(String.init) ?? ""
                let parts = statsToken.split(separator: "/")
                if parts.count >= 2, let avg = Double(parts[1]), avg.isFinite, avg >= 0, avg < 60_000 {
                    return avg
                }
            }

            // Fallback per-packet line: "... time=18.541 ms"
            if let range = line.range(of: "time=") {
                let after = line[range.upperBound...]
                let numStr = after.prefix { $0.isNumber || $0 == "." }
                if let ms = Double(numStr), ms.isFinite, ms >= 0, ms < 60_000 {
                    perPacketSamples.append(ms)
                }
            }
        }
        guard !perPacketSamples.isEmpty else { return nil }
        let avg = perPacketSamples.reduce(0, +) / Double(perPacketSamples.count)
        return (avg.isFinite && avg >= 0 && avg < 60_000) ? avg : nil
    }
}
