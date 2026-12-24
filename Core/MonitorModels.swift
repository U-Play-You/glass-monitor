import Foundation

// MARK: - Global Settings & Configuration Models

public enum RefreshInterval: Int, Codable, CaseIterable, Identifiable, Sendable {
    case fiveMinutes = 5
    case tenMinutes = 10
    case fifteenMinutes = 15
    case thirtyMinutes = 30
    case sixtyMinutes = 60

    public var id: Int { rawValue }

    public var displayName: String {
        "\(rawValue) 分钟"
    }
}

public enum TrafficMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case egressOnly
    case bidirectional

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .egressOnly: return "仅出站（单向估算）"
        case .bidirectional: return "出入双向合计"
        }
    }
}

public struct AppSettings: Codable, Equatable, Sendable {
    public var refreshInterval: RefreshInterval
    public var trafficMode: TrafficMode
    public var sshTimeoutSeconds: Int
    public var strictHostKeyChecking: Bool
    /// Kept for settings compatibility; runtime SSH always uses the app-managed `ssh_config` isolated from `~/.ssh/config`.
    public var isolateSSHConfig: Bool

    public init(
        refreshInterval: RefreshInterval = .tenMinutes,
        trafficMode: TrafficMode = .egressOnly,
        sshTimeoutSeconds: Int = 6,
        strictHostKeyChecking: Bool = true,
        isolateSSHConfig: Bool = true
    ) {
        self.refreshInterval = refreshInterval
        self.trafficMode = trafficMode
        self.sshTimeoutSeconds = sshTimeoutSeconds
        self.strictHostKeyChecking = strictHostKeyChecking
        self.isolateSSHConfig = isolateSSHConfig
    }
}

public struct ServerConfig: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var sortOrder: Int
    public var name: String
    public var sshHost: String
    /// Concrete IP/domain resolved once from `~/.ssh/config` (or entered directly) and persisted in SQLite.
    public var resolvedHostname: String?
    /// Optional explicit OpenSSH `HostKeyAlias` persisted in SQLite.
    public var hostKeyAlias: String?
    public var port: Int?
    public var username: String?
    public var managedKeyId: String?
    public var identityFile: String?
    public var networkInterface: String?
    public var probePort: Int?
    public var showTemperature: Bool
    public var isCore: Bool
    public var enabled: Bool
    public var monthlyQuotaGB: Double?
    public var showQuotaRing: Bool
    /// Monthly billing cycle reset day (1...28, default 1)
    public var billingResetDay: Int

    public init(
        id: String = UUID().uuidString,
        sortOrder: Int = 0,
        name: String,
        sshHost: String,
        resolvedHostname: String? = nil,
        hostKeyAlias: String? = nil,
        port: Int? = nil,
        username: String? = nil,
        managedKeyId: String? = nil,
        identityFile: String? = nil,
        networkInterface: String? = nil,
        probePort: Int? = nil,
        showTemperature: Bool = false,
        isCore: Bool = true,
        enabled: Bool = true,
        monthlyQuotaGB: Double? = nil,
        showQuotaRing: Bool = false,
        billingResetDay: Int = 1
    ) {
        self.id = id
        self.sortOrder = sortOrder
        self.name = name
        self.sshHost = sshHost
        self.resolvedHostname = resolvedHostname
        self.hostKeyAlias = hostKeyAlias
        self.port = port
        self.username = username
        self.managedKeyId = managedKeyId
        self.identityFile = identityFile
        self.networkInterface = networkInterface
        self.probePort = probePort
        self.showTemperature = showTemperature
        self.isCore = isCore
        self.enabled = enabled
        self.monthlyQuotaGB = monthlyQuotaGB
        self.showQuotaRing = showQuotaRing
        self.billingResetDay = min(max(billingResetDay, 1), 28)
    }

    public var effectiveHostname: String {
        if let h = resolvedHostname?.trimmingCharacters(in: .whitespacesAndNewlines), !h.isEmpty {
            return h
        }
        return sshHost.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Safe `Host` stanza identifier inside the app-managed `ssh_config`.
    public var managedHostAlias: String {
        let filtered = id.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        let suffix = filtered.isEmpty ? "node" : String(filtered.prefix(40))
        return "gm-\(suffix)"
    }
}

// MARK: - Vault Metadata Models (Non-Secret Views)

public struct ManagedSSHKey: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let keyType: String
    public let publicKey: String
    public let fingerprintSHA256: String
    public let isHardwareSE: Bool
    public let createdAt: Date

    public init(
        id: String,
        name: String,
        keyType: String,
        publicKey: String,
        fingerprintSHA256: String,
        isHardwareSE: Bool = false,
        createdAt: Date
    ) {
        self.id = id
        self.name = name
        self.keyType = keyType
        self.publicKey = publicKey
        self.fingerprintSHA256 = fingerprintSHA256
        self.isHardwareSE = isHardwareSE
        self.createdAt = createdAt
    }
}

public enum FingerprintTrustOrigin: String, Codable, Sendable {
    case manualVerified
    case tofuObserved
}

public struct TrustedHostFingerprint: Identifiable, Equatable, Sendable {
    public let id: String
    public let host: String
    public let port: Int
    /// True when `host` is an OpenSSH `HostKeyAlias` (matched verbatim without `[host]:port` brackets even on non-22 ports).
    public let isHostKeyAlias: Bool
    public let keyType: String
    public let publicKey: String
    public let fingerprintSHA256: String
    public let trustOrigin: FingerprintTrustOrigin
    public let trustedAt: Date
    public let lastVerifiedAt: Date

    public init(
        id: String = UUID().uuidString,
        host: String,
        port: Int,
        isHostKeyAlias: Bool = false,
        keyType: String,
        publicKey: String,
        fingerprintSHA256: String,
        trustOrigin: FingerprintTrustOrigin = .manualVerified,
        trustedAt: Date = Date(),
        lastVerifiedAt: Date = Date()
    ) {
        self.id = id
        self.host = host
        self.port = port
        self.isHostKeyAlias = isHostKeyAlias
        self.keyType = keyType
        self.publicKey = publicKey
        self.fingerprintSHA256 = fingerprintSHA256
        self.trustOrigin = trustOrigin
        self.trustedAt = trustedAt
        self.lastVerifiedAt = lastVerifiedAt
    }

    /// Matches Apple OpenSSH `get_hostfile_hostname_ipaddr()`: explicit HostKeyAlias uses bare alias;
    /// normal hostnames use `host` on port 22 and `[host]:port` otherwise.
    public var knownHostsTarget: String {
        if isHostKeyAlias || port == 22 {
            return host
        }
        return "[\(host)]:\(port)"
    }
}

public struct ScannedFingerprintDiff: Identifiable, Equatable, Sendable {
    public var id: String { "\(candidate.host):\(candidate.port):\(candidate.isHostKeyAlias ? "alias" : "host"):\(candidate.keyType)" }
    public let candidate: TrustedHostFingerprint
    public let existingMatch: TrustedHostFingerprint?
    /// True when an existing trusted key for the same (host, port, keyType) has a DIFFERENT public key (possible MITM or host reinstall!)
    public var isKeyChanged: Bool {
        guard let existing = existingMatch else { return false }
        return existing.publicKey != candidate.publicKey || existing.fingerprintSHA256 != candidate.fingerprintSHA256
    }
}

public struct TrafficBaseline: Sendable {
    public let serverId: String
    public let lastTxBytes: UInt64
    public let lastRxBytes: UInt64
    public let lastCpuTotal: Double
    public let lastCpuIdle: Double
    public let lastSampleAt: Date
}

// MARK: - Telemetry Snapshot Models

public enum ServerStatus: String, Codable, Sendable {
    case online
    case offline
    case disabled
}

public struct ServerMetrics: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let shortName: String
    public let sshHost: String
    public let status: ServerStatus
    public let cpuPercent: Double
    public let memPercent: Double?
    public let uploadBytesPerSec: Double
    public let downloadBytesPerSec: Double
    public let uptimeSeconds: TimeInterval
    public let cycleTrafficGB: Double
    public let quotaLimitGB: Double?
    public let billingResetDay: Int
    public let latencyMs: Double?
    public let tempCelsius: Double?
    public let isCore: Bool
    public let errorMessage: String?

    public init(
        id: String,
        name: String,
        shortName: String? = nil,
        sshHost: String,
        status: ServerStatus,
        cpuPercent: Double,
        memPercent: Double?,
        uploadBytesPerSec: Double,
        downloadBytesPerSec: Double,
        uptimeSeconds: TimeInterval,
        cycleTrafficGB: Double,
        quotaLimitGB: Double? = nil,
        billingResetDay: Int = 1,
        latencyMs: Double? = nil,
        tempCelsius: Double? = nil,
        isCore: Bool = false,
        errorMessage: String? = nil
    ) {
        self.id = id
        self.name = name
        self.shortName = shortName ?? name
        self.sshHost = sshHost
        self.status = status
        self.cpuPercent = cpuPercent
        self.memPercent = memPercent
        self.uploadBytesPerSec = uploadBytesPerSec
        self.downloadBytesPerSec = downloadBytesPerSec
        self.uptimeSeconds = uptimeSeconds
        self.cycleTrafficGB = cycleTrafficGB
        self.quotaLimitGB = quotaLimitGB
        self.billingResetDay = billingResetDay
        self.latencyMs = latencyMs
        self.tempCelsius = tempCelsius
        self.isCore = isCore
        self.errorMessage = errorMessage
    }
}

public struct QuotaSummary: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let shortLabel: String
    public let usedGB: Double
    public let limitGB: Double

    public init(id: String? = nil, label: String, shortLabel: String, usedGB: Double, limitGB: Double) {
        self.id = id ?? label
        self.label = label
        self.shortLabel = shortLabel
        self.usedGB = usedGB
        self.limitGB = limitGB
    }

    public var progress: Double {
        guard limitGB.isFinite, limitGB > 0, usedGB.isFinite else { return 0 }
        return min(max(usedGB / limitGB, 0), 1)
    }

    public var isWarning: Bool { progress >= 0.80 }
    public var isCritical: Bool { progress >= 0.92 }

    public var summaryText: String {
        let u = usedGB.isFinite ? max(0, usedGB) : 0
        let l = limitGB.isFinite ? max(0, limitGB) : 0
        return String(format: "%.1f / %.0f GB", u, l)
    }
}

public struct MonitorSnapshot: Codable, Equatable, Sendable {
    public let nodes: [ServerMetrics]
    public let quotas: [QuotaSummary]
    public let updatedAt: Date
    public let isDemo: Bool
    public let refreshCount: Int

    public var quota: QuotaSummary? { quotas.first }

    public init(
        nodes: [ServerMetrics],
        quotas: [QuotaSummary] = [],
        updatedAt: Date = Date(),
        isDemo: Bool = false,
        refreshCount: Int = 0
    ) {
        self.nodes = nodes
        self.quotas = quotas
        self.updatedAt = updatedAt
        self.isDemo = isDemo
        self.refreshCount = refreshCount
    }

    public var onlineCount: Int {
        nodes.filter { $0.status == .online }.count
    }

    public var totalCount: Int {
        nodes.count
    }

    public var coreNodes: [ServerMetrics] {
        let preferred = nodes.filter(\.isCore)
        if preferred.count >= 4 {
            return Array(preferred.prefix(4))
        }
        let remainder = nodes.filter { !$0.isCore }
        return Array((preferred + remainder).prefix(4))
    }
}

// MARK: - Input Validation Helpers

public enum SSHInputValidator {
    public static func isSafeHostOrAlias(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.count <= 253, !s.hasPrefix("-") else { return false }
        return s.allSatisfy { ch in
            ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "-" || ch == "_" || ch == ":")
        }
    }

    public static func isSafeUsername(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.count <= 64, !s.hasPrefix("-") else { return false }
        return s.allSatisfy { ch in
            ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "-" || ch == "_" || ch == "@")
        }
    }

    public static func isSafeInterfaceName(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.count <= 32, !s.hasPrefix("-") else { return false }
        return s.allSatisfy { ch in
            ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_" || ch == ".")
        }
    }

    public static let supportedHostKeyTypes: [String] = [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-rsa",
    ]

    public static func isSupportedHostKeyType(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return supportedHostKeyTypes.contains(s)
    }

    public static func hostKeyTypePriority(_ keyType: String) -> Int {
        supportedHostKeyTypes.firstIndex(of: keyType) ?? Int.max
    }

    public static func hostKeyAlgorithms(forKeyTypes keyTypes: Set<String>) -> String {
        var algs: [String] = []
        if keyTypes.contains("ssh-ed25519") { algs.append("ssh-ed25519") }
        if keyTypes.contains("ecdsa-sha2-nistp256") { algs.append("ecdsa-sha2-nistp256") }
        if keyTypes.contains("ecdsa-sha2-nistp384") { algs.append("ecdsa-sha2-nistp384") }
        if keyTypes.contains("ecdsa-sha2-nistp521") { algs.append("ecdsa-sha2-nistp521") }
        if keyTypes.contains("ssh-rsa") {
            algs.append("rsa-sha2-512")
            algs.append("rsa-sha2-256")
        }
        return algs.isEmpty
            ? "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"
            : algs.joined(separator: ",")
    }

    public static func shortHostKeyBadge(for keyType: String) -> String {
        switch keyType {
        case "ssh-ed25519": return "Ed25519"
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521": return "ECDSA"
        case "ssh-rsa": return "RSA"
        default: return keyType
        }
    }

    public static func isSafeKeyType(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s == raw, s.count <= 64 else { return false }
        return s.allSatisfy { ch in
            ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "@" || ch == ".")
        }
    }

    public static func isSafePublicKeyBase64(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s == raw, s.count >= 32, s.count <= 8192 else { return false }
        guard s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "/" || $0 == "=") }) else {
            return false
        }
        return Data(base64Encoded: s) != nil
    }
}

// MARK: - Formatters (Finite & Bounds Safe)

public enum MonitorFormatters {
    public static func speed(_ bytesPerSec: Double) -> String {
        guard bytesPerSec.isFinite, bytesPerSec > 0 else { return "0B" }
        let clamped = min(bytesPerSec, 1e12)
        let kb = 1024.0
        let mb = kb * 1024.0
        let gb = mb * 1024.0
        if clamped >= gb {
            return String(format: "%.1fG", clamped / gb)
        } else if clamped >= mb {
            return String(format: "%.1fM", clamped / mb)
        } else if clamped >= kb {
            let val = clamped / kb
            return val >= 100 ? String(format: "%.0fK", val) : String(format: "%.1fK", val)
        } else {
            return String(format: "%.0fB", clamped)
        }
    }

    public static func uptime(_ seconds: TimeInterval, compact: Bool = false) -> String {
        guard seconds.isFinite, seconds > 0, seconds < 3.15e9 else { return "--" }
        let total = Int(seconds)
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let mins = (total % 3_600) / 60
        if compact {
            if days > 0 { return "\(days)d" }
            if hours > 0 { return "\(hours)h" }
            return "\(max(1, mins))m"
        }
        if days > 0 {
            return "\(days)d \(hours)h"
        } else if hours > 0 {
            return "\(hours)h \(mins)m"
        } else {
            return "\(max(1, mins))m"
        }
    }

    public static func totalGB(_ gb: Double) -> String {
        guard gb.isFinite, gb > 0 else { return "0M" }
        let clamped = min(gb, 1e7)
        if clamped < 1.0 {
            let mb = clamped * 1024.0
            if mb < 1.0 { return "<1M" }
            return String(format: "%.0fM", mb)
        }
        if clamped >= 1000 {
            return String(format: "%.1fT", clamped / 1024.0)
        }
        return clamped >= 100 ? String(format: "%.0fG", clamped) : String(format: "%.1fG", clamped)
    }

    public static func percent(_ value: Double) -> String {
        guard value.isFinite else { return "--" }
        return String(format: "%.0f%%", min(max(value, 0), 100))
    }

    public static func latency(_ ms: Double) -> String {
        guard ms.isFinite, ms >= 0, ms < 60_000 else { return "--" }
        if ms < 1 { return "<1ms" }
        return String(format: "%.0fms", ms)
    }

    public static func temp(_ celsius: Double) -> String {
        guard celsius.isFinite, celsius >= 0, celsius <= 150 else { return "--" }
        return String(format: "%.0f°C", celsius)
    }

    public static func timeString(_ date: Date) -> String {
        var ts = time_t(date.timeIntervalSince1970)
        var tmVal = tm()
        localtime_r(&ts, &tmVal)
        return String(format: "%02d:%02d:%02d", tmVal.tm_hour, tmVal.tm_min, tmVal.tm_sec)
    }
}
