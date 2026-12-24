import Darwin
import Foundation
import SQLite3

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public enum MonitorDBError: Error, LocalizedError {
    case openFailed(String)
    case sqlFailed(String)
    case notFound
    case integrityCheckFailed(String)
    case staleRevision

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): return "数据库不可用：\(msg)"
        case .sqlFailed(let msg): return "SQLite 执行失败：\(msg)"
        case .notFound: return "未找到目标记录"
        case .integrityCheckFailed(let msg): return "数据完整性校验失败：\(msg)"
        case .staleRevision: return "信任库在扫描后已发生变更，请重新扫描核对"
        }
    }
}

/// Embedded SQLite 3 vault with:
/// - `PRAGMA user_version` versioned schema migration & fail-closed init (never leaves half-initialized `db` handle)
/// - `SQLITE_OPEN_NOFOLLOW` + FD-anchored `0700`/`0600` protection + strict `-wal`/`-shm` verification + verified WAL checkpoint
/// - Throwing atomic `BEGIN IMMEDIATE` / `ROLLBACK` transactions
/// - AES-256-GCM encrypted `ssh_keys` (canonical v2 AAD with automatic v1-to-v2 legacy AAD upgrade)
/// - Strict fail-closed HKDF-HMAC-SHA256 integrity verification on `host_fingerprints` (including `is_host_key_alias`)
/// - Non-overwriting TOFU insertion (`INSERT OR IGNORE`) + atomic batch trust updates
/// - Overflow-safe REAL SUM monthly billing-cycle traffic estimation (`billing_reset_day` 1..28)
public final class MonitorDatabase: @unchecked Sendable {
    public static let shared = MonitorDatabase()

    private static let currentSchemaVersion: Int32 = 6
    private static let isHardwareSEEdition: Bool = true
    private static let activeMACBackend: String = "se"
    private let lock = NSLock()
    private var db: OpaquePointer?
    public private(set) var initError: String?

    public var databaseURL: URL {
        SecureFS.appSupportDirectory.appendingPathComponent("monitor.sqlite")
    }

    public var managedSSHConfigURL: URL {
        SecureFS.appSupportDirectory.appendingPathComponent("ssh_config")
    }

    public var snapshotCacheURL: URL {
        SecureFS.appSupportDirectory.appendingPathComponent("snapshot_cache.json")
    }

    private init() {
        do {
            try openAndMigrate()
        } catch {
            self.initError = error.localizedDescription
            fputs("[GlassMonitor] DB init error: \(error.localizedDescription)\n", stderr)
        }
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    public func checkpointForShutdown() {
        if lock.try() {
            defer { lock.unlock() }
            if let db {
                _ = sqlite3_wal_checkpoint_v2(db, nil, SQLITE_CHECKPOINT_PASSIVE, nil, nil)
            }
        }
    }

    private func openAndMigrate() throws {
        try lock.withLock {
            try SecureFS.ensurePrivateDirectory(SecureFS.appSupportDirectory, excludeFromBackup: true)
            var handle: OpaquePointer?
            let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW
            let rc = sqlite3_open_v2(databaseURL.path, &handle, flags, nil)
            guard rc == SQLITE_OK, let handle else {
                let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "rc=\(rc)"
                if let handle { sqlite3_close(handle) }
                throw MonitorDBError.openFailed(msg)
            }

            var committed = false
            defer {
                if !committed {
                    sqlite3_close(handle)
                    self.db = nil
                }
            }

            try SecureFS.protectExistingRegularFile(databaseURL, excludeFromBackup: true)
            try execOn(handle, "PRAGMA foreign_keys = ON;")
            try execOn(handle, "PRAGMA secure_delete = ON;")
            try execOn(handle, "PRAGMA busy_timeout = 3000;")

            let journalMode = try querySingleStringOn(handle, "PRAGMA journal_mode = WAL;")?.lowercased()
            guard journalMode == "wal" else {
                throw MonitorDBError.openFailed("无法启用 SQLite WAL 模式（当前：\(journalMode ?? "nil")）")
            }
            try protectAuxiliaryDBFilesLocked()

            let existingVersion = try querySingleIntOn(handle, "PRAGMA user_version;")
            if existingVersion > Self.currentSchemaVersion {
                throw MonitorDBError.openFailed("数据库版本 (\(existingVersion)) 高于当前程序支持版本 (\(Self.currentSchemaVersion))")
            }

            try inTransactionOn(handle) {
                try createBaseSchemaOn(handle)
                if existingVersion < 2 {
                    try migrateToV2On(handle)
                }
                if existingVersion < 3 {
                    try migrateToV3On(handle)
                }
                if existingVersion < 4 {
                    try migrateToV4On(handle)
                }
                if existingVersion < 5 {
                    try migrateToV5On(handle)
                }
                if existingVersion < 6 {
                    try migrateToV6On(handle)
                }
                try execOn(handle, "PRAGMA user_version = \(Self.currentSchemaVersion);")
            }

            try protectAuxiliaryDBFilesLocked()
            self.db = handle
            committed = true
        }
    }

    private func createBaseSchemaOn(_ handle: OpaquePointer) throws {
        try execOn(handle, """
        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ssh_keys (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            key_type TEXT NOT NULL,
            public_key TEXT NOT NULL,
            fingerprint_sha256 TEXT NOT NULL,
            encrypted_pem BLOB NOT NULL,
            is_hardware_se INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS host_fingerprints (
            id TEXT PRIMARY KEY,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            is_host_key_alias INTEGER NOT NULL DEFAULT 0,
            key_type TEXT NOT NULL,
            public_key TEXT NOT NULL,
            fingerprint_sha256 TEXT NOT NULL,
            trust_origin TEXT NOT NULL DEFAULT 'manualVerified',
            mac_backend TEXT NOT NULL DEFAULT 'se',
            row_mac BLOB NOT NULL,
            trusted_at REAL NOT NULL,
            last_verified_at REAL NOT NULL,
            UNIQUE(host, port, is_host_key_alias, key_type, mac_backend)
        );

        CREATE TABLE IF NOT EXISTS servers (
            id TEXT PRIMARY KEY,
            sort_order INTEGER NOT NULL,
            name TEXT NOT NULL,
            ssh_host TEXT NOT NULL,
            resolved_hostname TEXT,
            host_key_alias TEXT,
            port INTEGER,
            username TEXT,
            managed_key_id TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
            identity_file TEXT,
            network_interface TEXT,
            probe_port INTEGER,
            show_temperature INTEGER NOT NULL DEFAULT 0,
            is_core INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            monthly_quota_gb REAL,
            show_quota_ring INTEGER NOT NULL DEFAULT 0,
            billing_reset_day INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS traffic_baselines (
            server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
            last_tx_bytes INTEGER NOT NULL,
            last_rx_bytes INTEGER NOT NULL,
            last_cpu_total REAL NOT NULL DEFAULT 0,
            last_cpu_idle REAL NOT NULL DEFAULT 0,
            last_sample_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS traffic_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
            recorded_at REAL NOT NULL,
            delta_tx_bytes INTEGER NOT NULL,
            delta_rx_bytes INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_traffic_samples_server_time
            ON traffic_samples(server_id, recorded_at);
        """)
    }

    /// Versioned migration from legacy v0/v1 schema to v2:
    /// - Rebuilds legacy `host_fingerprints` table if missing `row_mac` or `is_host_key_alias`,
    ///   requiring users to explicitly re-verify unauthenticated legacy host fingerprints (never forging MACs!).
    /// - Adds `billing_reset_day` to `servers` if migrating from an older schema.
    private func migrateToV2On(_ handle: OpaquePointer) throws {
        let fpCols = try tableColumnsOn(handle, table: "host_fingerprints")
        if !fpCols.contains("row_mac") || !fpCols.contains("is_host_key_alias") {
            // Legacy host_fingerprints lacked HMAC protection or HostKeyAlias flag:
            // preserve backup table for audit and start a clean MAC-verified table requiring explicit re-verification.
            try execOn(handle, "DROP TABLE IF EXISTS host_fingerprints_legacy_unverified;")
            try execOn(handle, "ALTER TABLE host_fingerprints RENAME TO host_fingerprints_legacy_unverified;")
            try execOn(handle, """
            CREATE TABLE host_fingerprints (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                is_host_key_alias INTEGER NOT NULL DEFAULT 0,
                key_type TEXT NOT NULL,
                public_key TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL,
                trust_origin TEXT NOT NULL DEFAULT 'manualVerified',
                row_mac BLOB NOT NULL,
                trusted_at REAL NOT NULL,
                last_verified_at REAL NOT NULL,
                UNIQUE(host, port, is_host_key_alias, key_type)
            );
            """)
        }

        let srvCols = try tableColumnsOn(handle, table: "servers")
        if !srvCols.contains("billing_reset_day") {
            try execOn(handle, "ALTER TABLE servers ADD COLUMN billing_reset_day INTEGER NOT NULL DEFAULT 1;")
        }
    }

    private func migrateToV3On(_ handle: OpaquePointer) throws {
        let srvCols = try tableColumnsOn(handle, table: "servers")
        if !srvCols.contains("resolved_hostname") {
            try execOn(handle, "ALTER TABLE servers ADD COLUMN resolved_hostname TEXT;")
        }
        if !srvCols.contains("host_key_alias") {
            try execOn(handle, "ALTER TABLE servers ADD COLUMN host_key_alias TEXT;")
        }
    }

    private func migrateToV4On(_ handle: OpaquePointer) throws {
        let srvCols = try tableColumnsOn(handle, table: "servers")
        if !srvCols.contains("show_quota_ring") {
            try execOn(handle, "ALTER TABLE servers ADD COLUMN show_quota_ring INTEGER NOT NULL DEFAULT 0;")
        }
    }

    private func migrateToV5On(_ handle: OpaquePointer) throws {
        let keyCols = try tableColumnsOn(handle, table: "ssh_keys")
        if !keyCols.contains("is_hardware_se") {
            try execOn(handle, "ALTER TABLE ssh_keys ADD COLUMN is_hardware_se INTEGER NOT NULL DEFAULT 0;")
        }
        try execOn(handle, "DELETE FROM app_settings WHERE key IN ('useControlMaster', 'seZeroPersistDefaultApplied');")
    }

    private func migrateToV6On(_ handle: OpaquePointer) throws {
        let fpCols = try tableColumnsOn(handle, table: "host_fingerprints")
        if !fpCols.contains("mac_backend") {
            let backend = Self.activeMACBackend
            try execOn(handle, """
            CREATE TABLE host_fingerprints_v6 (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                is_host_key_alias INTEGER NOT NULL DEFAULT 0,
                key_type TEXT NOT NULL,
                public_key TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL,
                trust_origin TEXT NOT NULL DEFAULT 'manualVerified',
                mac_backend TEXT NOT NULL DEFAULT '\(backend)',
                row_mac BLOB NOT NULL,
                trusted_at REAL NOT NULL,
                last_verified_at REAL NOT NULL,
                UNIQUE(host, port, is_host_key_alias, key_type, mac_backend)
            );
            INSERT INTO host_fingerprints_v6(
                id, host, port, is_host_key_alias, key_type, public_key, fingerprint_sha256,
                trust_origin, mac_backend, row_mac, trusted_at, last_verified_at
            )
            SELECT id, host, port, is_host_key_alias, key_type, public_key, fingerprint_sha256,
                   trust_origin, '\(backend)', row_mac, trusted_at, last_verified_at
            FROM host_fingerprints;
            DROP TABLE host_fingerprints;
            ALTER TABLE host_fingerprints_v6 RENAME TO host_fingerprints;
            """)
        }
    }

    private func tableColumnsOn(_ handle: OpaquePointer, table: String) throws -> Set<String> {
        var cols: Set<String> = []
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "PRAGMA table_info(\(table));", -1, &stmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(handle)))
        }
        defer { sqlite3_finalize(stmt) }
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                if let name = columnText(stmt, 1) { cols.insert(name) }
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(handle)))
            }
        }
        return cols
    }

    private func protectAuxiliaryDBFilesLocked() throws {
        for suffix in ["-wal", "-shm", "-journal"] {
            let auxURL = URL(fileURLWithPath: databaseURL.path + suffix)
            if FileManager.default.fileExists(atPath: auxURL.path) {
                try SecureFS.protectExistingRegularFile(auxURL, excludeFromBackup: true)
            }
        }
    }

    private func requireDBLocked() throws -> OpaquePointer {
        guard let db else {
            throw MonitorDBError.openFailed(initError ?? "数据库未初始化")
        }
        return db
    }

    // MARK: - Canonical AAD & Integrity Helpers

    private static func keyAADv2(id: String, keyType: String, publicKey: String, fingerprintSHA256: String) -> Data {
        Data("v2|ssh_key|\(id)|\(keyType)|\(publicKey)|\(fingerprintSHA256)".utf8)
    }

    private static func keyAADv1Legacy(id: String) -> Data {
        Data("ssh_key:\(id)".utf8)
    }

    private static func fingerprintMACPayload(_ fp: TrustedHostFingerprint) -> Data {
        Data("v2|fp|\(fp.host)|\(fp.port)|\(fp.isHostKeyAlias ? 1 : 0)|\(fp.keyType)|\(fp.publicKey)|\(fp.fingerprintSHA256)|\(fp.trustOrigin.rawValue)".utf8)
    }

    private func hasAnyVaultRecordsLocked() throws -> Bool {
        let db = try requireDBLocked()
        let seFlag = Self.isHardwareSEEdition ? 1 : 0
        let kCount = try querySingleIntOn(db, "SELECT COUNT(*) FROM ssh_keys WHERE is_hardware_se = \(seFlag);")
        let fCount = try querySingleIntOn(db, "SELECT COUNT(*) FROM host_fingerprints WHERE mac_backend = '\(Self.activeMACBackend)';")
        return (kCount + fCount) > 0
    }

    public func currentTrustRevision() -> Int {
        lock.withLock {
            guard let db else { return 0 }
            return Int(querySettingOn(db, "trustRevision") ?? "1") ?? 1
        }
    }

    private func bumpTrustRevisionOn(_ db: OpaquePointer) throws {
        let cur = Int(querySettingOn(db, "trustRevision") ?? "1") ?? 1
        try upsertSettingOn(db, key: "trustRevision", value: "\(cur + 1)")
    }

    // MARK: - App Settings & Servers

    public func loadSettings() -> AppSettings {
        lock.withLock {
            guard let db else { return AppSettings() }
            var map: [String: String] = [:]
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, "SELECT key, value FROM app_settings;", -1, &stmt, nil) == SQLITE_OK {
                defer { sqlite3_finalize(stmt) }
                while sqlite3_step(stmt) == SQLITE_ROW {
                    if let k = columnText(stmt, 0), let v = columnText(stmt, 1) {
                        map[k] = v
                    }
                }
            }
            let interval = Int(map["refreshInterval"] ?? "").flatMap(RefreshInterval.init(rawValue:)) ?? .tenMinutes
            let mode = map["trafficMode"].flatMap(TrafficMode.init(rawValue:)) ?? .egressOnly
            let timeout = Int(map["sshTimeoutSeconds"] ?? "") ?? 6
            let strictHK = (map["strictHostKeyChecking"] ?? "1") != "0"
            let isolateCfg = (map["isolateSSHConfig"] ?? "1") != "0"

            return AppSettings(
                refreshInterval: interval,
                trafficMode: mode,
                sshTimeoutSeconds: max(3, min(timeout, 30)),
                strictHostKeyChecking: strictHK,
                isolateSSHConfig: isolateCfg
            )
        }
    }

    public func hasCompletedInitialSSHConfigBootstrap() -> Bool {
        lock.withLock {
            guard let db else { return false }
            return querySettingOn(db, "initialSSHConfigImported") == "1"
        }
    }

    public func markInitialSSHConfigBootstrapCompleted() throws {
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                try upsertSettingOn(db, key: "initialSSHConfigImported", value: "1")
            }
            try protectAuxiliaryDBFilesLocked()
        }
    }

    /// Materializes a strictly sanitized, `0600` app-owned SSH config file from SQLite `servers`
    /// so runtime SSH never depends on or inherits user `~/.ssh/config`.
    public func writeManagedSSHConfigFile(
        for customServers: [ServerConfig]? = nil,
        to customURL: URL? = nil,
        verifiedFingerprints: [TrustedHostFingerprint]? = nil
    ) throws -> URL {
        let list = customServers ?? loadServers()
        let fps = verifiedFingerprints ?? ((try? listVerifiedHostFingerprints()) ?? [])
        let targetURL = customURL ?? managedSSHConfigURL
        var lines: [String] = [
            "# Managed by Glass Monitor (generated strictly from local SQLite database)",
            "# Never inherits ~/.ssh/config; unsafe directives are prohibited.",
            "",
        ]

        var seenAliases: Set<String> = []
        for srv in list {
            let hostAlias = srv.managedHostAlias
            guard seenAliases.insert(hostAlias).inserted else { continue }
            let hostname = srv.effectiveHostname
            guard SSHInputValidator.isSafeHostOrAlias(hostname) else { continue }
            let port = (srv.port.map { (1...65535).contains($0) ? $0 : 22 }) ?? 22
            let cleanHKA: String? = {
                guard let hka = srv.hostKeyAlias?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !hka.isEmpty,
                      SSHInputValidator.isSafeHostOrAlias(hka) else { return nil }
                return hka
            }()
            let isAlias = (cleanHKA != nil)
            let lookupTarget = cleanHKA ?? hostname
            let matchedKeyTypes = Set(
                fps.filter { fp in
                    if isAlias {
                        return fp.host == lookupTarget && (fp.isHostKeyAlias || fp.port == 22)
                    }
                    return fp.host == lookupTarget && fp.port == port && !fp.isHostKeyAlias
                }.map(\.keyType)
            )

            lines.append("Host \(hostAlias)")
            lines.append("    HostName \(hostname)")
            lines.append("    Port \(port)")
            if let user = srv.username?.trimmingCharacters(in: .whitespacesAndNewlines),
               !user.isEmpty,
               SSHInputValidator.isSafeUsername(user) {
                lines.append("    User \(user)")
            }
            if let hka = cleanHKA {
                lines.append("    HostKeyAlias \(hka)")
            }
            lines.append("    HostKeyAlgorithms \(SSHInputValidator.hostKeyAlgorithms(forKeyTypes: matchedKeyTypes))")
            lines.append("")
        }

        lines.append(contentsOf: [
            "Host *",
            "    BatchMode yes",
            "    ForwardAgent no",
            "    ForwardX11 no",
            "    ClearAllForwardings yes",
            "    PermitLocalCommand no",
            "    UpdateHostKeys no",
            "    VerifyHostKeyDNS no",
            "    KnownHostsCommand none",
            "    HashKnownHosts no",
            "    GlobalKnownHostsFile /dev/null",
            "    ControlMaster no",
            "    ControlPath none",
            "    HostKeyAlgorithms \(SSHInputValidator.hostKeyAlgorithms(forKeyTypes: []))",
            "    LogLevel ERROR",
            "",
        ])

        let content = lines.joined(separator: "\n")
        try SecureFS.ensurePrivateDirectory(targetURL.deletingLastPathComponent(), excludeFromBackup: true)
        try SecureFS.writePrivateFile(Data(content.utf8), to: targetURL, excludeFromBackup: true)
        return targetURL
    }

    public func saveSettings(_ settings: AppSettings) throws {
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                try saveSettingsOn(db, settings)
            }
            try protectAuxiliaryDBFilesLocked()
        }
    }

    public func saveSettingsAndServers(settings: AppSettings, servers: [ServerConfig]) throws {
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                try saveSettingsOn(db, settings)
                try replaceServersOn(db, servers)
                try bumpTrustRevisionOn(db)
            }
            try protectAuxiliaryDBFilesLocked()
        }
        _ = try? writeManagedSSHConfigFile(for: servers)
    }

    private func saveSettingsOn(_ db: OpaquePointer, _ settings: AppSettings) throws {
        try execOn(db, "DELETE FROM app_settings WHERE key IN ('useControlMaster', 'seZeroPersistDefaultApplied');")
        let pairs: [(String, String)] = [
            ("refreshInterval", "\(settings.refreshInterval.rawValue)"),
            ("trafficMode", settings.trafficMode.rawValue),
            ("sshTimeoutSeconds", "\(max(3, min(settings.sshTimeoutSeconds, 30)))"),
            ("strictHostKeyChecking", settings.strictHostKeyChecking ? "1" : "0"),
            ("isolateSSHConfig", settings.isolateSSHConfig ? "1" : "0"),
        ]
        for (k, v) in pairs {
            try upsertSettingOn(db, key: k, value: v)
        }
    }

    private func querySettingOn(_ db: OpaquePointer, _ key: String) -> String? {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT value FROM app_settings WHERE key = ?;", -1, &stmt, nil) == SQLITE_OK else {
            return nil
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, key)
        return sqlite3_step(stmt) == SQLITE_ROW ? columnText(stmt, 0) : nil
    }

    private func upsertSettingOn(_ db: OpaquePointer, key: String, value: String) throws {
        var stmt: OpaquePointer?
        let sql = "INSERT INTO app_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value;"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, key)
        bindText(stmt, 2, value)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    // MARK: - Servers CRUD

    public func loadServers() -> [ServerConfig] {
        lock.withLock {
            guard let db else { return [] }
            var list: [ServerConfig] = []
            let seFlag = Self.isHardwareSEEdition ? 1 : 0
            let sql = """
            SELECT s.id, s.sort_order, s.name, s.ssh_host, s.resolved_hostname, s.host_key_alias, s.port, s.username,
                   CASE WHEN k.is_hardware_se = \(seFlag) THEN s.managed_key_id ELSE NULL END,
                   s.identity_file, s.network_interface, s.probe_port, s.show_temperature,
                   s.is_core, s.enabled, s.monthly_quota_gb, s.show_quota_ring, s.billing_reset_day
            FROM servers s
            LEFT JOIN ssh_keys k ON s.managed_key_id = k.id
            ORDER BY s.sort_order ASC, s.name ASC;
            """
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                defer { sqlite3_finalize(stmt) }
                while sqlite3_step(stmt) == SQLITE_ROW {
                    guard let id = columnText(stmt, 0),
                          let name = columnText(stmt, 2),
                          let sshHost = columnText(stmt, 3) else { continue }
                    list.append(ServerConfig(
                        id: id,
                        sortOrder: Int(sqlite3_column_int(stmt, 1)),
                        name: name,
                        sshHost: sshHost,
                        resolvedHostname: columnText(stmt, 4),
                        hostKeyAlias: columnText(stmt, 5),
                        port: columnOptionalInt(stmt, 6),
                        username: columnText(stmt, 7),
                        managedKeyId: columnText(stmt, 8),
                        identityFile: columnText(stmt, 9),
                        networkInterface: columnText(stmt, 10),
                        probePort: columnOptionalInt(stmt, 11),
                        showTemperature: sqlite3_column_int(stmt, 12) != 0,
                        isCore: sqlite3_column_int(stmt, 13) != 0,
                        enabled: sqlite3_column_int(stmt, 14) != 0,
                        monthlyQuotaGB: columnOptionalDouble(stmt, 15),
                        showQuotaRing: sqlite3_column_int(stmt, 16) != 0,
                        billingResetDay: Int(sqlite3_column_int(stmt, 17))
                    ))
                }
            }
            return list
        }
    }

    public func upsertSingleServer(_ server: ServerConfig) throws {
        try upsertServersSubset([server])
    }

    public func upsertServersSubset(_ subset: [ServerConfig]) throws {
        guard !subset.isEmpty else { return }
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                let existingMeta = try loadExistingServerTrackingMetaOn(db)
                var maxOrder = existingMeta.values.map(\.sortOrder).max() ?? -1
                for srv in subset {
                    let order: Int
                    if let old = existingMeta[srv.id] {
                        order = srv.sortOrder >= 0 ? srv.sortOrder : old.sortOrder
                        if old.effectiveHost != srv.effectiveHostname || old.cleanInterface != Self.normalizedInterface(srv.networkInterface) {
                            try clearTrafficBaselineOn(db, serverId: srv.id)
                        }
                    } else {
                        maxOrder += 1
                        order = srv.sortOrder >= 0 ? srv.sortOrder : maxOrder
                    }
                    try upsertServerRowOn(db, server: srv, sortOrder: order)
                }
                try bumpTrustRevisionOn(db)
            }
            try protectAuxiliaryDBFilesLocked()
        }
        _ = try? writeManagedSSHConfigFile()
    }

    private struct ExistingServerTrackingMeta {
        let sortOrder: Int
        let effectiveHost: String
        let cleanInterface: String
    }

    private static func normalizedInterface(_ raw: String?) -> String {
        raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    private func loadExistingServerTrackingMetaOn(_ db: OpaquePointer) throws -> [String: ExistingServerTrackingMeta] {
        var meta: [String: ExistingServerTrackingMeta] = [:]
        var qStmt: OpaquePointer?
        let sql = "SELECT id, sort_order, ssh_host, resolved_hostname, network_interface FROM servers;"
        guard sqlite3_prepare_v2(db, sql, -1, &qStmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(qStmt) }
        while true {
            let rc = sqlite3_step(qStmt)
            if rc == SQLITE_ROW {
                guard let id = columnText(qStmt, 0),
                      let sshHost = columnText(qStmt, 2) else { continue }
                let order = Int(sqlite3_column_int(qStmt, 1))
                let resolved = columnText(qStmt, 3)?.trimmingCharacters(in: .whitespacesAndNewlines)
                let effHost = (resolved?.isEmpty == false) ? resolved! : sshHost.trimmingCharacters(in: .whitespacesAndNewlines)
                let iface = Self.normalizedInterface(columnText(qStmt, 4))
                meta[id] = ExistingServerTrackingMeta(sortOrder: order, effectiveHost: effHost, cleanInterface: iface)
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
            }
        }
        return meta
    }

    private func clearTrafficBaselineOn(_ db: OpaquePointer, serverId: String) throws {
        var bStmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "DELETE FROM traffic_baselines WHERE server_id = ?;", -1, &bStmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(bStmt) }
        bindText(bStmt, 1, serverId)
        guard sqlite3_step(bStmt) == SQLITE_DONE else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    private func upsertServerRowOn(_ db: OpaquePointer, server srv: ServerConfig, sortOrder: Int) throws {
        let upsertSQL = """
        INSERT INTO servers(
            id, sort_order, name, ssh_host, resolved_hostname, host_key_alias, port, username,
            managed_key_id, identity_file, network_interface, probe_port, show_temperature,
            is_core, enabled, monthly_quota_gb, show_quota_ring, billing_reset_day
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            sort_order=excluded.sort_order,
            name=excluded.name,
            ssh_host=excluded.ssh_host,
            resolved_hostname=excluded.resolved_hostname,
            host_key_alias=excluded.host_key_alias,
            port=excluded.port,
            username=excluded.username,
            managed_key_id=excluded.managed_key_id,
            identity_file=excluded.identity_file,
            network_interface=excluded.network_interface,
            probe_port=excluded.probe_port,
            show_temperature=excluded.show_temperature,
            is_core=excluded.is_core,
            enabled=excluded.enabled,
            monthly_quota_gb=excluded.monthly_quota_gb,
            show_quota_ring=excluded.show_quota_ring,
            billing_reset_day=excluded.billing_reset_day;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, upsertSQL, -1, &stmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, srv.id)
        sqlite3_bind_int(stmt, 2, Int32(sortOrder))
        bindText(stmt, 3, srv.name)
        bindText(stmt, 4, srv.sshHost)
        bindOptionalText(stmt, 5, srv.resolvedHostname)
        bindOptionalText(stmt, 6, srv.hostKeyAlias)
        bindOptionalInt(stmt, 7, srv.port)
        bindOptionalText(stmt, 8, srv.username)
        bindOptionalText(stmt, 9, srv.managedKeyId)
        bindOptionalText(stmt, 10, srv.identityFile)
        bindOptionalText(stmt, 11, srv.networkInterface)
        bindOptionalInt(stmt, 12, srv.probePort)
        sqlite3_bind_int(stmt, 13, srv.showTemperature ? 1 : 0)
        sqlite3_bind_int(stmt, 14, srv.isCore ? 1 : 0)
        sqlite3_bind_int(stmt, 15, srv.enabled ? 1 : 0)
        bindOptionalDouble(stmt, 16, srv.monthlyQuotaGB)
        sqlite3_bind_int(stmt, 17, srv.showQuotaRing ? 1 : 0)
        sqlite3_bind_int(stmt, 18, Int32(min(max(srv.billingResetDay, 1), 28)))
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    private func replaceServersOn(_ db: OpaquePointer, _ servers: [ServerConfig]) throws {
        let incomingIds = Set(servers.map(\.id))
        let existingMeta = try loadExistingServerTrackingMetaOn(db)

        for oldId in existingMeta.keys where !incomingIds.contains(oldId) {
            var dStmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, "DELETE FROM servers WHERE id = ?;", -1, &dStmt, nil) == SQLITE_OK else {
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
            }
            defer { sqlite3_finalize(dStmt) }
            bindText(dStmt, 1, oldId)
            guard sqlite3_step(dStmt) == SQLITE_DONE else {
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
            }
        }

        for (idx, srv) in servers.enumerated() {
            if let old = existingMeta[srv.id],
               old.effectiveHost != srv.effectiveHostname || old.cleanInterface != Self.normalizedInterface(srv.networkInterface) {
                try clearTrafficBaselineOn(db, serverId: srv.id)
            }
            try upsertServerRowOn(db, server: srv, sortOrder: idx)
        }
    }

    // MARK: - Encrypted SSH Keys Vault (v2 AAD + Legacy v1 Migration + Verified WAL Checkpoint)

    public func storeEncryptedKey(
        id: String = UUID().uuidString,
        name: String,
        keyType: String,
        publicKey: String,
        fingerprintSHA256: String,
        pemData: Data,
        isHardwareSE: Bool = true
    ) throws -> ManagedSSHKey {
        guard SSHInputValidator.isSafeKeyType(keyType),
              SSHInputValidator.isSafePublicKeyBase64(publicKey),
              let computedFP = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(publicKey)"),
              computedFP == fingerprintSHA256 else {
            throw MonitorDBError.integrityCheckFailed("公钥与指纹不匹配")
        }

        let allowCreate = try lock.withLock { !(try hasAnyVaultRecordsLocked()) }
        let aad = Self.keyAADv2(id: id, keyType: keyType, publicKey: publicKey, fingerprintSHA256: fingerprintSHA256)
        let encrypted = try VaultCrypto.shared.seal(pemData, associatedData: aad, allowCreateMasterKey: allowCreate)
        let now = Date()

        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                let sql = """
                INSERT INTO ssh_keys(id, name, key_type, public_key, fingerprint_sha256, encrypted_pem, is_hardware_se, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?);
                """
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, 1, id)
                bindText(stmt, 2, name)
                bindText(stmt, 3, keyType)
                bindText(stmt, 4, publicKey)
                bindText(stmt, 5, fingerprintSHA256)
                _ = encrypted.withUnsafeBytes { raw in
                    sqlite3_bind_blob(stmt, 6, raw.baseAddress, Int32(raw.count), SQLITE_TRANSIENT)
                }
                sqlite3_bind_int(stmt, 7, isHardwareSE ? 1 : 0)
                sqlite3_bind_double(stmt, 8, now.timeIntervalSince1970)
                guard sqlite3_step(stmt) == SQLITE_DONE else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                try bumpTrustRevisionOn(db)
            }
            try protectAuxiliaryDBFilesLocked()
        }

        return ManagedSSHKey(
            id: id,
            name: name,
            keyType: keyType,
            publicKey: publicKey,
            fingerprintSHA256: fingerprintSHA256,
            isHardwareSE: isHardwareSE,
            createdAt: now
        )
    }

    public func listManagedKeys() -> [ManagedSSHKey] {
        lock.withLock {
            guard let db else { return [] }
            var keys: [ManagedSSHKey] = []
            let seFlag = Self.isHardwareSEEdition ? 1 : 0
            let sql = "SELECT id, name, key_type, public_key, fingerprint_sha256, is_hardware_se, created_at FROM ssh_keys WHERE is_hardware_se = \(seFlag) ORDER BY created_at DESC;"
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                defer { sqlite3_finalize(stmt) }
                while sqlite3_step(stmt) == SQLITE_ROW {
                    guard let id = columnText(stmt, 0),
                          let name = columnText(stmt, 1),
                          let keyType = columnText(stmt, 2),
                          let pub = columnText(stmt, 3),
                          let storedFP = columnText(stmt, 4),
                          let recomputedFP = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(keyType) \(pub)"),
                          recomputedFP == storedFP else { continue }
                    keys.append(ManagedSSHKey(
                        id: id,
                        name: name,
                        keyType: keyType,
                        publicKey: pub,
                        fingerprintSHA256: recomputedFP,
                        isHardwareSE: sqlite3_column_int(stmt, 5) != 0,
                        createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))
                    ))
                }
            }
            return keys
        }
    }

    /// Decrypts a managed SSH key using canonical v2 AAD, with seamless upgrade from legacy v1 AAD if present.
    public func loadDecryptedKeyPEM(id: String) throws -> Data {
        let row: (keyType: String, pub: String, fp: String, enc: Data) = try lock.withLock {
            let db = try requireDBLocked()
            let sql = "SELECT key_type, public_key, fingerprint_sha256, encrypted_pem FROM ssh_keys WHERE id = ?;"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
            }
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, id)
            let rc = sqlite3_step(stmt)
            guard rc == SQLITE_ROW else {
                if rc == SQLITE_DONE { throw MonitorDBError.notFound }
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
            }
            guard let kt = columnText(stmt, 0),
                  let pub = columnText(stmt, 1),
                  let fp = columnText(stmt, 2),
                  let bytes = sqlite3_column_blob(stmt, 3) else {
                throw MonitorDBError.integrityCheckFailed("私钥记录字段缺失")
            }
            let count = Int(sqlite3_column_bytes(stmt, 3))
            return (kt, pub, fp, Data(bytes: bytes, count: count))
        }

        guard let recomputed = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(row.keyType) \(row.pub)"),
              recomputed == row.fp else {
            throw MonitorDBError.integrityCheckFailed("私钥公钥元数据指纹异常")
        }

        let aadV2 = Self.keyAADv2(id: id, keyType: row.keyType, publicKey: row.pub, fingerprintSHA256: row.fp)
        do {
            return try VaultCrypto.shared.open(row.enc, associatedData: aadV2)
        } catch VaultSecurityError.decryptionFailed {
            // Backward-compatible legacy v1 AAD upgrade path: decrypt with v1 and immediately re-seal with v2!
            let plaintext = try VaultCrypto.shared.open(row.enc, associatedData: Self.keyAADv1Legacy(id: id))
            if let resealed = try? VaultCrypto.shared.seal(plaintext, associatedData: aadV2, allowCreateMasterKey: false) {
                try? lock.withLock {
                    let db = try requireDBLocked()
                    try inTransactionOn(db) {
                        var uStmt: OpaquePointer?
                        guard sqlite3_prepare_v2(db, "UPDATE ssh_keys SET encrypted_pem = ? WHERE id = ?;", -1, &uStmt, nil) == SQLITE_OK else {
                            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                        }
                        defer { sqlite3_finalize(uStmt) }
                        _ = resealed.withUnsafeBytes { raw in
                            sqlite3_bind_blob(uStmt, 1, raw.baseAddress, Int32(raw.count), SQLITE_TRANSIENT)
                        }
                        bindText(uStmt, 2, id)
                        guard sqlite3_step(uStmt) == SQLITE_DONE else {
                            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                        }
                    }
                }
            }
            return plaintext
        }
    }

    public func deleteManagedKey(id: String) throws {
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, "DELETE FROM ssh_keys WHERE id = ?;", -1, &stmt, nil) == SQLITE_OK else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, 1, id)
                guard sqlite3_step(stmt) == SQLITE_DONE else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                try bumpTrustRevisionOn(db)
            }
            // Verify WAL truncate checkpoint completes without busy lock (R-08)
            var ckptStmt: OpaquePointer?
            if sqlite3_prepare_v2(db, "PRAGMA wal_checkpoint(TRUNCATE);", -1, &ckptStmt, nil) == SQLITE_OK {
                defer { sqlite3_finalize(ckptStmt) }
                if sqlite3_step(ckptStmt) == SQLITE_ROW {
                    let busy = sqlite3_column_int(ckptStmt, 0)
                    if busy != 0 {
                        fputs("[GlassMonitor] Warning: WAL checkpoint busy after key delete\n", stderr)
                    }
                }
            }
            try protectAuxiliaryDBFilesLocked()
        }
    }

    // MARK: - Trusted Host Fingerprints Vault (100% Fail-Closed + Atomic Batch + Non-Overwriting TOFU)

    /// Atomically upsert a batch of manually-verified host fingerprints with optional optimistic trust-revision guard.
    public func upsertHostFingerprintsBatch(
        _ fps: [TrustedHostFingerprint],
        expectedTrustRevision: Int? = nil
    ) throws {
        guard !fps.isEmpty else { return }
        let allowCreate = try lock.withLock { !(try hasAnyVaultRecordsLocked()) }

        var signedRows: [(fp: TrustedHostFingerprint, mac: Data)] = []
        for fp in fps {
            guard SSHInputValidator.isSafeHostOrAlias(fp.host),
                  (1...65535).contains(fp.port),
                  SSHInputValidator.isSafeKeyType(fp.keyType),
                  SSHInputValidator.isSafePublicKeyBase64(fp.publicKey),
                  let recomputed = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(fp.keyType) \(fp.publicKey)"),
                  recomputed == fp.fingerprintSHA256 else {
                throw MonitorDBError.integrityCheckFailed("主机指纹格式无效：\(fp.host)")
            }
            let mac = try VaultCrypto.shared.computeIntegrityMAC(
                for: Self.fingerprintMACPayload(fp),
                contextInfo: "host-fingerprints-mac-v2",
                allowCreateMasterKey: allowCreate && signedRows.isEmpty
            )
            signedRows.append((fp, mac))
        }

        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                if let expectedRev = expectedTrustRevision {
                    let curRev = Int(querySettingOn(db, "trustRevision") ?? "1") ?? 1
                    guard curRev == expectedRev else {
                        throw MonitorDBError.staleRevision
                    }
                }
                let sql = """
                INSERT INTO host_fingerprints(
                    id, host, port, is_host_key_alias, key_type, public_key, fingerprint_sha256,
                    trust_origin, mac_backend, row_mac, trusted_at, last_verified_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(host, port, is_host_key_alias, key_type, mac_backend) DO UPDATE SET
                    public_key=excluded.public_key,
                    fingerprint_sha256=excluded.fingerprint_sha256,
                    trust_origin=excluded.trust_origin,
                    row_mac=excluded.row_mac,
                    last_verified_at=excluded.last_verified_at;
                """
                for item in signedRows {
                    let fp = item.fp
                    var stmt: OpaquePointer?
                    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }
                    defer { sqlite3_finalize(stmt) }
                    bindText(stmt, 1, fp.id)
                    bindText(stmt, 2, fp.host)
                    sqlite3_bind_int(stmt, 3, Int32(fp.port))
                    sqlite3_bind_int(stmt, 4, fp.isHostKeyAlias ? 1 : 0)
                    bindText(stmt, 5, fp.keyType)
                    bindText(stmt, 6, fp.publicKey)
                    bindText(stmt, 7, fp.fingerprintSHA256)
                    bindText(stmt, 8, fp.trustOrigin.rawValue)
                    bindText(stmt, 9, Self.activeMACBackend)
                    _ = item.mac.withUnsafeBytes { raw in
                        sqlite3_bind_blob(stmt, 10, raw.baseAddress, Int32(raw.count), SQLITE_TRANSIENT)
                    }
                    sqlite3_bind_double(stmt, 11, fp.trustedAt.timeIntervalSince1970)
                    sqlite3_bind_double(stmt, 12, fp.lastVerifiedAt.timeIntervalSince1970)
                    guard sqlite3_step(stmt) == SQLITE_DONE else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }
                }
                try bumpTrustRevisionOn(db)
            }
            try protectAuxiliaryDBFilesLocked()
        }
        _ = try? writeManagedSSHConfigFile()
    }

    /// Persist a TOFU-observed host fingerprint ONLY if no existing record exists for `(host, port, is_host_key_alias, key_type)`.
    /// Never overwrites concurrent manual trust decisions! (R-05)
    public func insertTOFUHostFingerprintIfAbsent(_ fp: TrustedHostFingerprint) throws {
        let tofuFP = TrustedHostFingerprint(
            id: fp.id,
            host: fp.host,
            port: fp.port,
            isHostKeyAlias: fp.isHostKeyAlias,
            keyType: fp.keyType,
            publicKey: fp.publicKey,
            fingerprintSHA256: fp.fingerprintSHA256,
            trustOrigin: .tofuObserved,
            trustedAt: fp.trustedAt,
            lastVerifiedAt: fp.lastVerifiedAt
        )
        guard SSHInputValidator.isSafeHostOrAlias(tofuFP.host),
              (1...65535).contains(tofuFP.port),
              SSHInputValidator.isSafeKeyType(tofuFP.keyType),
              SSHInputValidator.isSafePublicKeyBase64(tofuFP.publicKey),
              let recomputed = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(tofuFP.keyType) \(tofuFP.publicKey)"),
              recomputed == tofuFP.fingerprintSHA256 else {
            throw MonitorDBError.integrityCheckFailed("TOFU 主机指纹格式无效：\(tofuFP.host)")
        }
        let allowCreate = try lock.withLock { !(try hasAnyVaultRecordsLocked()) }
        let mac = try VaultCrypto.shared.computeIntegrityMAC(
            for: Self.fingerprintMACPayload(tofuFP),
            contextInfo: "host-fingerprints-mac-v2",
            allowCreateMasterKey: allowCreate
        )

        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                let sql = """
                INSERT OR IGNORE INTO host_fingerprints(
                    id, host, port, is_host_key_alias, key_type, public_key, fingerprint_sha256,
                    trust_origin, mac_backend, row_mac, trusted_at, last_verified_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, 1, tofuFP.id)
                bindText(stmt, 2, tofuFP.host)
                sqlite3_bind_int(stmt, 3, Int32(tofuFP.port))
                sqlite3_bind_int(stmt, 4, tofuFP.isHostKeyAlias ? 1 : 0)
                bindText(stmt, 5, tofuFP.keyType)
                bindText(stmt, 6, tofuFP.publicKey)
                bindText(stmt, 7, tofuFP.fingerprintSHA256)
                bindText(stmt, 8, tofuFP.trustOrigin.rawValue)
                bindText(stmt, 9, Self.activeMACBackend)
                _ = mac.withUnsafeBytes { raw in
                    sqlite3_bind_blob(stmt, 10, raw.baseAddress, Int32(raw.count), SQLITE_TRANSIENT)
                }
                sqlite3_bind_double(stmt, 11, tofuFP.trustedAt.timeIntervalSince1970)
                sqlite3_bind_double(stmt, 12, tofuFP.lastVerifiedAt.timeIntervalSince1970)
                guard sqlite3_step(stmt) == SQLITE_DONE else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                if sqlite3_changes(db) > 0 {
                    try bumpTrustRevisionOn(db)
                }
            }
            try protectAuxiliaryDBFilesLocked()
        }
        _ = try? writeManagedSSHConfigFile()
    }

    /// 100% fail-closed verified host fingerprint reader (R-02):
    /// Throws on DB unavailability, SQL prepare/step errors, missing/malformed columns, or HMAC mismatch.
    public func listVerifiedHostFingerprints() throws -> [TrustedHostFingerprint] {
        struct RawRow {
            let fp: TrustedHostFingerprint
            let mac: Data
        }
        let rawRows: [RawRow] = try lock.withLock {
            let db = try requireDBLocked()
            var rows: [RawRow] = []
            let sql = """
            SELECT id, host, port, is_host_key_alias, key_type, public_key, fingerprint_sha256,
                   trust_origin, row_mac, trusted_at, last_verified_at
            FROM host_fingerprints
            WHERE mac_backend = '\(Self.activeMACBackend)'
            ORDER BY host ASC, port ASC, key_type ASC;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
            }
            defer { sqlite3_finalize(stmt) }

            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_ROW {
                    guard let id = columnText(stmt, 0),
                          let host = columnText(stmt, 1),
                          let keyType = columnText(stmt, 4),
                          let pub = columnText(stmt, 5),
                          let sha = columnText(stmt, 6),
                          let originRaw = columnText(stmt, 7),
                          let origin = FingerprintTrustOrigin(rawValue: originRaw),
                          let macBytes = sqlite3_column_blob(stmt, 8) else {
                        throw MonitorDBError.integrityCheckFailed("主机指纹表包含缺失或损坏字段")
                    }
                    let macLen = Int(sqlite3_column_bytes(stmt, 8))
                    guard macLen == 32 else {
                        throw MonitorDBError.integrityCheckFailed("主机指纹 MAC 长度异常：\(host)")
                    }
                    let fp = TrustedHostFingerprint(
                        id: id,
                        host: host,
                        port: Int(sqlite3_column_int(stmt, 2)),
                        isHostKeyAlias: sqlite3_column_int(stmt, 3) != 0,
                        keyType: keyType,
                        publicKey: pub,
                        fingerprintSHA256: sha,
                        trustOrigin: origin,
                        trustedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 9)),
                        lastVerifiedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 10))
                    )
                    rows.append(RawRow(fp: fp, mac: Data(bytes: macBytes, count: macLen)))
                } else if rc == SQLITE_DONE {
                    break
                } else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
            }
            return rows
        }

        var verified: [TrustedHostFingerprint] = []
        for r in rawRows {
            let fp = r.fp
            guard SSHInputValidator.isSafeHostOrAlias(fp.host),
                  (1...65535).contains(fp.port),
                  SSHInputValidator.isSafeKeyType(fp.keyType),
                  SSHInputValidator.isSafePublicKeyBase64(fp.publicKey),
                  let recomputed = VaultCrypto.sshFingerprintSHA256(publicKeyLine: "\(fp.keyType) \(fp.publicKey)"),
                  recomputed == fp.fingerprintSHA256 else {
                throw MonitorDBError.integrityCheckFailed("发现格式异常的主机指纹记录：\(fp.host)")
            }
            let ok = try VaultCrypto.shared.verifyIntegrityMAC(
                r.mac,
                for: Self.fingerprintMACPayload(fp),
                contextInfo: "host-fingerprints-mac-v2"
            )
            guard ok else {
                throw MonitorDBError.integrityCheckFailed("主机指纹 HMAC 校验失败（记录可能被篡改）：\(fp.knownHostsTarget)")
            }
            verified.append(fp)
        }
        return verified
    }

    public func deleteHostFingerprint(id: String) throws {
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, "DELETE FROM host_fingerprints WHERE id = ?;", -1, &stmt, nil) == SQLITE_OK else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, 1, id)
                guard sqlite3_step(stmt) == SQLITE_DONE else {
                    throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                }
                try bumpTrustRevisionOn(db)
            }
            try protectAuxiliaryDBFilesLocked()
        }
        _ = try? writeManagedSSHConfigFile()
    }

    public func writeControlledKnownHostsFile(to customURL: URL? = nil) throws -> (url: URL, verifiedFingerprints: [TrustedHostFingerprint]) {
        let fps = try listVerifiedHostFingerprints()
        let url = customURL ?? SecureFS.agentRuntimeDirectory.appendingPathComponent("known_hosts")
        let lines = fps.map { "\($0.knownHostsTarget) \($0.keyType) \($0.publicKey)" }
        let content = lines.joined(separator: "\n") + (lines.isEmpty ? "" : "\n")
        try SecureFS.writePrivateFile(Data(content.utf8), to: url, excludeFromBackup: true)
        return (url, fps)
    }

    // MARK: - Traffic Baselines & Overflow-Safe Monthly Billing Cycle Estimation

    public func loadBaseline(serverId: String) -> TrafficBaseline? {
        lock.withLock {
            guard let db else { return nil }
            let sql = "SELECT last_tx_bytes, last_rx_bytes, last_cpu_total, last_cpu_idle, last_sample_at FROM traffic_baselines WHERE server_id = ?;"
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, 1, serverId)
                if sqlite3_step(stmt) == SQLITE_ROW {
                    return TrafficBaseline(
                        serverId: serverId,
                        lastTxBytes: UInt64(max(0, sqlite3_column_int64(stmt, 0))),
                        lastRxBytes: UInt64(max(0, sqlite3_column_int64(stmt, 1))),
                        lastCpuTotal: sqlite3_column_double(stmt, 2),
                        lastCpuIdle: sqlite3_column_double(stmt, 3),
                        lastSampleAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 4))
                    )
                }
            }
            return nil
        }
    }

    public static func billingCycleStart(resetDay: Int, now: Date = Date()) -> Date {
        let cal = Calendar.current
        let clampedDay = min(max(resetDay, 1), 28)
        let comps = cal.dateComponents([.year, .month, .day], from: now)
        let curDay = comps.day ?? 1

        var startComps = DateComponents()
        startComps.year = comps.year
        startComps.month = comps.month
        startComps.day = clampedDay
        startComps.hour = 0
        startComps.minute = 0
        startComps.second = 0

        let thisMonthReset = cal.date(from: startComps) ?? now
        if curDay >= clampedDay {
            return thisMonthReset
        } else {
            return cal.date(byAdding: .month, value: -1, to: thisMonthReset) ?? thisMonthReset
        }
    }

    public func recordSampleAndEstimateCycleGB(
        serverId: String,
        txBytes: UInt64,
        rxBytes: UInt64,
        cpuTotal: Double,
        cpuIdle: Double,
        resetDay: Int,
        mode: TrafficMode,
        now: Date = Date()
    ) -> Double {
        lock.withLock {
            guard let db else { return 0 }
            do {
                return try inTransactionOn(db) {
                    var deltaTx: UInt64 = 0
                    var deltaRx: UInt64 = 0
                    var hasPrev = false

                    var qStmt: OpaquePointer?
                    guard sqlite3_prepare_v2(db, "SELECT last_tx_bytes, last_rx_bytes FROM traffic_baselines WHERE server_id = ?;", -1, &qStmt, nil) == SQLITE_OK else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }
                    defer { sqlite3_finalize(qStmt) }
                    bindText(qStmt, 1, serverId)
                    let qrc = sqlite3_step(qStmt)
                    if qrc == SQLITE_ROW {
                        hasPrev = true
                        let prevTx = UInt64(max(0, sqlite3_column_int64(qStmt, 0)))
                        let prevRx = UInt64(max(0, sqlite3_column_int64(qStmt, 1)))
                        deltaTx = txBytes >= prevTx ? (txBytes - prevTx) : txBytes
                        deltaRx = rxBytes >= prevRx ? (rxBytes - prevRx) : rxBytes
                    } else if qrc != SQLITE_DONE {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }

                    let ts = now.timeIntervalSince1970
                    let upSQL = """
                    INSERT INTO traffic_baselines(server_id, last_tx_bytes, last_rx_bytes, last_cpu_total, last_cpu_idle, last_sample_at)
                    VALUES(?, ?, ?, ?, ?, ?)
                    ON CONFLICT(server_id) DO UPDATE SET
                        last_tx_bytes=excluded.last_tx_bytes,
                        last_rx_bytes=excluded.last_rx_bytes,
                        last_cpu_total=excluded.last_cpu_total,
                        last_cpu_idle=excluded.last_cpu_idle,
                        last_sample_at=excluded.last_sample_at;
                    """
                    var uStmt: OpaquePointer?
                    guard sqlite3_prepare_v2(db, upSQL, -1, &uStmt, nil) == SQLITE_OK else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }
                    defer { sqlite3_finalize(uStmt) }
                    bindText(uStmt, 1, serverId)
                    sqlite3_bind_int64(uStmt, 2, Int64(min(txBytes, UInt64(Int64.max))))
                    sqlite3_bind_int64(uStmt, 3, Int64(min(rxBytes, UInt64(Int64.max))))
                    sqlite3_bind_double(uStmt, 4, cpuTotal.isFinite ? cpuTotal : 0)
                    sqlite3_bind_double(uStmt, 5, cpuIdle.isFinite ? cpuIdle : 0)
                    sqlite3_bind_double(uStmt, 6, ts)
                    guard sqlite3_step(uStmt) == SQLITE_DONE else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }

                    if hasPrev && (deltaTx > 0 || deltaRx > 0) {
                        var iStmt: OpaquePointer?
                        let iSQL = "INSERT INTO traffic_samples(server_id, recorded_at, delta_tx_bytes, delta_rx_bytes) VALUES(?, ?, ?, ?);"
                        guard sqlite3_prepare_v2(db, iSQL, -1, &iStmt, nil) == SQLITE_OK else {
                            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                        }
                        defer { sqlite3_finalize(iStmt) }
                        bindText(iStmt, 1, serverId)
                        sqlite3_bind_double(iStmt, 2, ts)
                        sqlite3_bind_int64(iStmt, 3, Int64(min(deltaTx, UInt64(Int64.max))))
                        sqlite3_bind_int64(iStmt, 4, Int64(min(deltaRx, UInt64(Int64.max))))
                        guard sqlite3_step(iStmt) == SQLITE_DONE else {
                            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                        }
                    }

                    let cutoff = ts - 65.0 * 86_400.0
                    var pStmt: OpaquePointer?
                    if sqlite3_prepare_v2(db, "DELETE FROM traffic_samples WHERE recorded_at < ?;", -1, &pStmt, nil) == SQLITE_OK {
                        defer { sqlite3_finalize(pStmt) }
                        sqlite3_bind_double(pStmt, 1, cutoff)
                        sqlite3_step(pStmt)
                    }

                    return queryCycleTrafficGBOn(db, serverId: serverId, resetDay: resetDay, mode: mode, now: now)
                }
            } catch {
                return queryCycleTrafficGBOn(db, serverId: serverId, resetDay: resetDay, mode: mode, now: now)
            }
        }
    }

    public func queryCycleTrafficGB(serverId: String, resetDay: Int, mode: TrafficMode, now: Date = Date()) -> Double {
        lock.withLock {
            guard let db else { return 0 }
            return queryCycleTrafficGBOn(db, serverId: serverId, resetDay: resetDay, mode: mode, now: now)
        }
    }

    private func queryCycleTrafficGBOn(_ db: OpaquePointer, serverId: String, resetDay: Int, mode: TrafficMode, now: Date) -> Double {
        let startTs = Self.billingCycleStart(resetDay: resetDay, now: now).timeIntervalSince1970
        // Cast to REAL before SUM to prevent SQLite 64-bit integer SUM overflow
        let sql = "SELECT COALESCE(SUM(CAST(delta_tx_bytes AS REAL)), 0.0), COALESCE(SUM(CAST(delta_rx_bytes AS REAL)), 0.0) FROM traffic_samples WHERE server_id = ? AND recorded_at >= ?;"
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, serverId)
            sqlite3_bind_double(stmt, 2, startTs)
            if sqlite3_step(stmt) == SQLITE_ROW {
                let tx = max(0.0, sqlite3_column_double(stmt, 0))
                let rx = max(0.0, sqlite3_column_double(stmt, 1))
                let totalBytes = (mode == .egressOnly) ? tx : (tx + rx)
                return totalBytes.isFinite ? (totalBytes / (1024.0 * 1024.0 * 1024.0)) : 0
            }
        }
        return 0
    }

    public func resetTraffic(serverId: String? = nil) throws {
        try lock.withLock {
            let db = try requireDBLocked()
            try inTransactionOn(db) {
                if let serverId {
                    var s1: OpaquePointer?
                    guard sqlite3_prepare_v2(db, "DELETE FROM traffic_samples WHERE server_id = ?;", -1, &s1, nil) == SQLITE_OK else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }
                    defer { sqlite3_finalize(s1) }
                    bindText(s1, 1, serverId)
                    guard sqlite3_step(s1) == SQLITE_DONE else {
                        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
                    }
                } else {
                    try execOn(db, "DELETE FROM traffic_samples;")
                }
            }
        }
    }

    // MARK: - Snapshot Cache (Sanitized, Private File)

    public func loadCachedSnapshot() -> MonitorSnapshot? {
        guard let data = try? Data(contentsOf: snapshotCacheURL), data.count <= 262_144 else { return nil }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return try? dec.decode(MonitorSnapshot.self, from: data)
    }

    public func saveCachedSnapshot(_ snapshot: MonitorSnapshot) {
        let sanitizedNodes = snapshot.nodes.map { n in
            ServerMetrics(
                id: n.id,
                name: n.name,
                shortName: n.shortName,
                sshHost: "",
                status: n.status,
                cpuPercent: n.cpuPercent,
                memPercent: n.memPercent,
                uploadBytesPerSec: n.uploadBytesPerSec,
                downloadBytesPerSec: n.downloadBytesPerSec,
                uptimeSeconds: n.uptimeSeconds,
                cycleTrafficGB: n.cycleTrafficGB,
                quotaLimitGB: n.quotaLimitGB,
                billingResetDay: n.billingResetDay,
                latencyMs: n.latencyMs,
                tempCelsius: n.tempCelsius,
                isCore: n.isCore,
                errorMessage: nil
            )
        }
        let clean = MonitorSnapshot(
            nodes: sanitizedNodes,
            quotas: snapshot.quotas,
            updatedAt: snapshot.updatedAt,
            isDemo: snapshot.isDemo,
            refreshCount: snapshot.refreshCount
        )
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        if let data = try? enc.encode(clean) {
            try? SecureFS.writePrivateFile(data, to: snapshotCacheURL, excludeFromBackup: true)
        }
    }

    // MARK: - Transaction & SQLite Helpers

    private func inTransactionOn<T>(_ db: OpaquePointer, _ body: () throws -> T) throws -> T {
        try execOn(db, "BEGIN IMMEDIATE;")
        do {
            let result = try body()
            try execOn(db, "COMMIT;")
            return result
        } catch {
            _ = try? execOn(db, "ROLLBACK;")
            throw error
        }
    }

    private func execOn(_ db: OpaquePointer, _ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? "rc=\(rc)"
            sqlite3_free(errMsg)
            throw MonitorDBError.sqlFailed(msg)
        }
    }

    private func querySingleStringOn(_ db: OpaquePointer, _ sql: String) throws -> String? {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW { return columnText(stmt, 0) }
        if rc == SQLITE_DONE { return nil }
        throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
    }

    private func querySingleIntOn(_ db: OpaquePointer, _ sql: String) throws -> Int {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_ROW else {
            throw MonitorDBError.sqlFailed(String(cString: sqlite3_errmsg(db)))
        }
        return Int(sqlite3_column_int(stmt, 0))
    }

    private func bindText(_ stmt: OpaquePointer?, _ idx: Int32, _ value: String) {
        sqlite3_bind_text(stmt, idx, value, -1, SQLITE_TRANSIENT)
    }

    private func bindOptionalText(_ stmt: OpaquePointer?, _ idx: Int32, _ value: String?) {
        if let value, !value.isEmpty { sqlite3_bind_text(stmt, idx, value, -1, SQLITE_TRANSIENT) }
        else { sqlite3_bind_null(stmt, idx) }
    }

    private func bindOptionalInt(_ stmt: OpaquePointer?, _ idx: Int32, _ value: Int?) {
        if let value { sqlite3_bind_int(stmt, idx, Int32(value)) }
        else { sqlite3_bind_null(stmt, idx) }
    }

    private func bindOptionalDouble(_ stmt: OpaquePointer?, _ idx: Int32, _ value: Double?) {
        if let value, value.isFinite { sqlite3_bind_double(stmt, idx, value) }
        else { sqlite3_bind_null(stmt, idx) }
    }

    private func columnText(_ stmt: OpaquePointer?, _ col: Int32) -> String? {
        guard let ptr = sqlite3_column_text(stmt, col) else { return nil }
        return String(cString: ptr)
    }

    private func columnOptionalInt(_ stmt: OpaquePointer?, _ col: Int32) -> Int? {
        sqlite3_column_type(stmt, col) == SQLITE_NULL ? nil : Int(sqlite3_column_int(stmt, col))
    }

    private func columnOptionalDouble(_ stmt: OpaquePointer?, _ col: Int32) -> Double? {
        sqlite3_column_type(stmt, col) == SQLITE_NULL ? nil : sqlite3_column_double(stmt, col)
    }
}

// MARK: - ~/.ssh/config Importer & Demo Snapshot

public enum SSHConfigImporter {
    private static let maxIncludeDepth = 8
    private static let maxIncludedFiles = 64
    private static let maxConfigFileBytes: Int64 = 512 * 1024

    public static func parseDefaultSSHConfig() -> [ServerConfig] {
        let sshDir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".ssh", isDirectory: true)
        let sshConfigURL = sshDir.appendingPathComponent("config")
        return parse(fileURL: sshConfigURL, baseDirectory: sshDir)
    }

    public static func parse(fileURL: URL, baseDirectory: URL? = nil) -> [ServerConfig] {
        let sshBase = baseDirectory ?? fileURL.deletingLastPathComponent()
        var state = ParserState(baseDirectory: sshBase)
        state.parseFile(at: fileURL, depth: 0)
        state.flushCurrent()
        return state.results
    }

    public static func parse(content: String, baseDirectory: URL? = nil) -> [ServerConfig] {
        let sshBase = baseDirectory ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".ssh", isDirectory: true)
        var state = ParserState(baseDirectory: sshBase)
        _ = state.parseContent(content, depth: 0)
        state.flushCurrent()
        return state.results
    }

    private struct ParserState {
        let baseDirectory: URL
        var results: [ServerConfig] = []
        var seenAliases: Set<String> = []
        var activeStack: Set<String> = []
        var includedFileCount: Int = 0

        var currentAliases: [String] = []
        var currentHostName: String?
        var currentHostKeyAlias: String?
        var currentPort: Int?
        var currentUser: String?
        var currentIdentity: String?

        mutating func flushCurrent() {
            for alias in currentAliases {
                guard SSHInputValidator.isSafeHostOrAlias(alias) else { continue }
                let key = alias.lowercased()
                guard !seenAliases.contains(key) else { continue }
                seenAliases.insert(key)
                results.append(ServerConfig(
                    id: "ssh-\(alias)",
                    sortOrder: results.count,
                    name: String(alias.prefix(10)),
                    sshHost: alias,
                    resolvedHostname: currentHostName,
                    hostKeyAlias: currentHostKeyAlias,
                    port: currentPort,
                    username: currentUser,
                    identityFile: currentIdentity,
                    showTemperature: false,
                    isCore: results.count < 4,
                    enabled: true,
                    billingResetDay: 1
                ))
            }
            currentAliases = []
            currentHostName = nil
            currentHostKeyAlias = nil
            currentPort = nil
            currentUser = nil
            currentIdentity = nil
        }

        mutating func parseFile(at url: URL, depth: Int) {
            guard depth <= SSHConfigImporter.maxIncludeDepth else { return }
            guard includedFileCount < SSHConfigImporter.maxIncludedFiles else { return }

            let canonical = url.resolvingSymlinksInPath().standardizedFileURL.path
            guard !activeStack.contains(canonical) else { return }

            var st = stat()
            guard stat(canonical, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG,
                  st.st_size >= 0,
                  Int64(st.st_size) <= SSHConfigImporter.maxConfigFileBytes else {
                return
            }

            guard let content = try? String(contentsOfFile: canonical, encoding: .utf8) else { return }
            includedFileCount += 1
            activeStack.insert(canonical)
            defer { activeStack.remove(canonical) }

            let definedSection = parseContent(content, depth: depth)
            if definedSection {
                flushCurrent()
            }
        }

        @discardableResult
        mutating func parseContent(_ content: String, depth: Int) -> Bool {
            var definedSection = false
            for rawLine in content.components(separatedBy: .newlines) {
                let line = stripComment(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
                if line.isEmpty { continue }
                let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" })
                guard parts.count == 2 else { continue }
                let key = parts[0].lowercased()
                var val = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
                if val.hasPrefix("=") {
                    val = String(val.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
                }
                if val.isEmpty { continue }

                switch key {
                case "include":
                    guard depth < SSHConfigImporter.maxIncludeDepth else { continue }
                    let patterns = splitShellTokens(val)
                    for pattern in patterns {
                        guard includedFileCount < SSHConfigImporter.maxIncludedFiles else { break }
                        for matchedURL in resolveIncludePattern(pattern) {
                            guard includedFileCount < SSHConfigImporter.maxIncludedFiles else { break }
                            parseFile(at: matchedURL, depth: depth + 1)
                        }
                    }
                case "host":
                    flushCurrent()
                    definedSection = true
                    currentAliases = splitShellTokens(val)
                case "match":
                    flushCurrent()
                    definedSection = true
                case "hostname":
                    guard !currentAliases.isEmpty else { continue }
                    let unquoted = unquote(val)
                    if currentHostName == nil, SSHInputValidator.isSafeHostOrAlias(unquoted) {
                        currentHostName = unquoted
                    }
                case "hostkeyalias":
                    guard !currentAliases.isEmpty else { continue }
                    let unquoted = unquote(val)
                    if currentHostKeyAlias == nil, SSHInputValidator.isSafeHostOrAlias(unquoted) {
                        currentHostKeyAlias = unquoted
                    }
                case "port":
                    guard !currentAliases.isEmpty else { continue }
                    if currentPort == nil, let p = Int(unquote(val)), (1...65535).contains(p) {
                        currentPort = p
                    }
                case "user":
                    guard !currentAliases.isEmpty else { continue }
                    let unquoted = unquote(val)
                    if currentUser == nil, SSHInputValidator.isSafeUsername(unquoted) {
                        currentUser = unquoted
                    }
                case "identityfile":
                    guard !currentAliases.isEmpty else { continue }
                    if currentIdentity == nil {
                        currentIdentity = unquote(val)
                    }
                default:
                    break
                }
            }
            return definedSection
        }

        private func resolveIncludePattern(_ rawPattern: String) -> [URL] {
            let trimmed = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return [] }

            let expandedPattern: String
            if trimmed == "~" {
                expandedPattern = FileManager.default.homeDirectoryForCurrentUser.path
            } else if trimmed.hasPrefix("~/") {
                expandedPattern = FileManager.default.homeDirectoryForCurrentUser
                    .appendingPathComponent(String(trimmed.dropFirst(2))).path
            } else if trimmed.hasPrefix("/") {
                expandedPattern = trimmed
            } else {
                expandedPattern = baseDirectory.appendingPathComponent(trimmed).path
            }

            var gt = glob_t()
            let rc = expandedPattern.withCString { cpat in
                glob(cpat, 0, nil, &gt)
            }
            defer { globfree(&gt) }
            guard rc == 0, let pathv = gt.gl_pathv else { return [] }

            var urls: [URL] = []
            let count = Int(gt.gl_matchc)
            urls.reserveCapacity(count)
            for i in 0..<count {
                if let cstr = pathv[i] {
                    urls.append(URL(fileURLWithPath: String(cString: cstr)))
                }
            }
            return urls
        }

        private func stripComment(_ line: String) -> String {
            var inDouble = false
            var inSingle = false
            var out = ""
            out.reserveCapacity(line.count)
            for ch in line {
                if ch == "\"" && !inSingle {
                    inDouble.toggle()
                } else if ch == "'" && !inDouble {
                    inSingle.toggle()
                } else if ch == "#" && !inDouble && !inSingle {
                    break
                }
                out.append(ch)
            }
            return out
        }

        private func splitShellTokens(_ value: String) -> [String] {
            var tokens: [String] = []
            var current = ""
            var inDouble = false
            var inSingle = false

            for ch in value {
                if ch == "\"" && !inSingle {
                    inDouble.toggle()
                } else if ch == "'" && !inDouble {
                    inSingle.toggle()
                } else if (ch == " " || ch == "\t") && !inDouble && !inSingle {
                    if !current.isEmpty {
                        tokens.append(current)
                        current = ""
                    }
                } else {
                    current.append(ch)
                }
            }
            if !current.isEmpty {
                tokens.append(current)
            }
            return tokens
        }

        private func unquote(_ value: String) -> String {
            if value.count >= 2,
               (value.hasPrefix("\"") && value.hasSuffix("\"")) ||
               (value.hasPrefix("'") && value.hasSuffix("'")) {
                return String(value.dropFirst().dropLast())
            }
            return value
        }
    }
}

public enum DemoSnapshotFactory {
    public static func makeDemoSnapshot(refreshCount: Int = 0) -> MonitorSnapshot {
        let nodes: [ServerMetrics] = [
            ServerMetrics(
                id: "demo-pve", name: "Home-PVE", shortName: "PVE", sshHost: "home-pve",
                status: .online, cpuPercent: 18, memPercent: 61,
                uploadBytesPerSec: 18_400, downloadBytesPerSec: 24_900,
                uptimeSeconds: 45 * 86_400 + 6 * 3_600, cycleTrafficGB: 14.2,
                tempCelsius: 51, isCore: true
            ),
            ServerMetrics(
                id: "demo-nas", name: "Home-NAS", shortName: "NAS", sshHost: "home-nas",
                status: .online, cpuPercent: 6, memPercent: 34,
                uploadBytesPerSec: 6_200, downloadBytesPerSec: 9_800,
                uptimeSeconds: 32 * 86_400 + 11 * 3_600, cycleTrafficGB: 8.6,
                tempCelsius: 48, isCore: true
            ),
            ServerMetrics(
                id: "demo-jp", name: "Tokyo-Node", shortName: "Tokyo", sshHost: "tokyo-vps",
                status: .online, cpuPercent: 12, memPercent: 28,
                uploadBytesPerSec: 1_850_000, downloadBytesPerSec: 2_320_000,
                uptimeSeconds: 64 * 86_400 + 3 * 3_600, cycleTrafficGB: 42.5,
                quotaLimitGB: 200, billingResetDay: 15, latencyMs: 58, isCore: true
            ),
            ServerMetrics(
                id: "demo-us", name: "US-West", shortName: "US-W", sshHost: "us-west",
                status: .online, cpuPercent: 24, memPercent: 45,
                uploadBytesPerSec: 420_000, downloadBytesPerSec: 680_000,
                uptimeSeconds: 19 * 86_400 + 15 * 3_600, cycleTrafficGB: 27.8,
                billingResetDay: 1, latencyMs: 136, isCore: true
            ),
            ServerMetrics(
                id: "demo-eu", name: "EU-Central", shortName: "EU", sshHost: "eu-central",
                status: .online, cpuPercent: 9, memPercent: 22,
                uploadBytesPerSec: 95_000, downloadBytesPerSec: 128_000,
                uptimeSeconds: 88 * 86_400 + 2 * 3_600, cycleTrafficGB: 11.4,
                billingResetDay: 1, latencyMs: 162, isCore: false
            ),
        ]

        return MonitorSnapshot(
            nodes: nodes,
            quotas: [
                QuotaSummary(
                    id: "demo-jp",
                    label: "Tokyo-Node 流量配额",
                    shortLabel: "Tokyo (15日)",
                    usedGB: 42.5,
                    limitGB: 200.0
                )
            ],
            updatedAt: Date(),
            isDemo: true,
            refreshCount: refreshCount
        )
    }
}
