import AppKit
import Darwin
import SwiftUI

// MARK: - Preferences

enum DesktopGlassStyle: String, CaseIterable {
    case clear
    case regular

    var title: String {
        switch self {
        case .clear: return "通透液态玻璃（Clear）"
        case .regular: return "标准液态玻璃（Regular）"
        }
    }
}

enum DesktopWidgetSize: String, CaseIterable {
    case large
    case medium

    var title: String {
        switch self {
        case .large: return "大号 · 全节点"
        case .medium: return "中号 · 2×2 核心"
        }
    }

    func cgSize(nodeCount: Int, quotaCount: Int) -> CGSize {
        switch self {
        case .medium:
            return CGSize(width: 352, height: quotaCount > 0 ? 174 : 154)
        case .large:
            let rows = max(1, min(nodeCount, 12))
            let base: CGFloat = 58
            let rowHeight: CGFloat = 37.5
            let quotaExtra: CGFloat = quotaCount > 0 ? (8 + CGFloat(quotaCount) * 26) : 0
            let height = min(max(base + CGFloat(rows) * rowHeight + quotaExtra, 150), 620)
            return CGSize(width: 352, height: height)
        }
    }
}

private enum DesktopPrefs {
    private static let d = UserDefaults.standard
    private static let keyOriginX = "glassmonitor.desktop.originX"
    private static let keyOriginY = "glassmonitor.desktop.originY"
    private static let keyHasOrigin = "glassmonitor.desktop.hasOrigin"
    private static let keyGlassStyle = "glassmonitor.desktop.glassStyle"
    private static let keyWidgetSize = "glassmonitor.desktop.widgetSize"
    private static let keyLocked = "glassmonitor.desktop.locked"

    static var savedOrigin: CGPoint? {
        get {
            guard d.bool(forKey: keyHasOrigin) else { return nil }
            return CGPoint(x: d.double(forKey: keyOriginX), y: d.double(forKey: keyOriginY))
        }
        set {
            if let pt = newValue {
                d.set(pt.x, forKey: keyOriginX)
                d.set(pt.y, forKey: keyOriginY)
                d.set(true, forKey: keyHasOrigin)
            } else {
                d.set(false, forKey: keyHasOrigin)
            }
        }
    }

    static var glassStyle: DesktopGlassStyle {
        get { DesktopGlassStyle(rawValue: d.string(forKey: keyGlassStyle) ?? "") ?? .clear }
        set { d.set(newValue.rawValue, forKey: keyGlassStyle) }
    }

    static var widgetSize: DesktopWidgetSize {
        get { DesktopWidgetSize(rawValue: d.string(forKey: keyWidgetSize) ?? "") ?? .large }
        set { d.set(newValue.rawValue, forKey: keyWidgetSize) }
    }

    static var isLocked: Bool {
        get { d.bool(forKey: keyLocked) }
        set { d.set(newValue, forKey: keyLocked) }
    }
}

// MARK: - ViewModel (Low-Frequency Timer + Screen-Lock Vault Lock + Coalesced Sleep/Wake)

@MainActor
final class GlassMonitorViewModel: ObservableObject {
    @Published var servers: [ServerConfig]
    @Published var settings: AppSettings
    @Published var snapshot: MonitorSnapshot
    @Published var widgetSize: DesktopWidgetSize = DesktopPrefs.widgetSize
    @Published var glassStyle: DesktopGlassStyle = DesktopPrefs.glassStyle
    @Published var isLocked: Bool = DesktopPrefs.isLocked
    @Published var isRefreshing: Bool = false
    @Published var refreshCounter: Int = 0

    var onSnapshotUpdated: (() -> Void)?
    var onVaultLocked: (() -> Void)?
    var onOnboardingCandidatesReady: (([DiscoveredSSHHostCandidate]) -> Void)?
    var onOpenMainInterfaceReady: (() -> Void)?

    private var timer: DispatchSourceTimer?
    private var refreshTask: Task<Void, Never>?
    private var isScreenLocked: Bool = false
    private var isDisplayAsleep: Bool = false
    private let lifecycleQueue = DispatchQueue(label: "com.uplayyou.glassmonitor.lifecycle")

    private var isPausedForSleepOrLock: Bool {
        isScreenLocked || isDisplayAsleep
    }

    init() {
        let loadedServers = MonitorDatabase.shared.loadServers()
        let loadedSettings = MonitorDatabase.shared.loadSettings()
        self.servers = loadedServers
        self.settings = loadedSettings

        if loadedServers.filter(\.enabled).isEmpty {
            self.snapshot = DemoSnapshotFactory.makeDemoSnapshot()
        } else {
            self.snapshot = MonitorDatabase.shared.loadCachedSnapshot()
                ?? DemoSnapshotFactory.makeDemoSnapshot()
        }

        setupLifecycleObservers()
        rescheduleTimer()
    }

    func startAfterLaunch(openMainOnReady: Bool) {
        if !MonitorDatabase.shared.hasCompletedInitialSSHConfigBootstrap() {
            let initialServers = servers
            let initialSettings = settings
            if initialServers.isEmpty {
                // Fresh first launch: scan ~/.ssh/config once and present interactive selection onboarding!
                Task { [weak self] in
                    guard let self else { return }
                    let candidates = await Task.detached(priority: .userInitiated) {
                        await SSHKeyMigrator.discoverCandidatesFromUserSSHConfig()
                    }.value
                    if !candidates.isEmpty, let present = self.onOnboardingCandidatesReady {
                        present(candidates)
                    } else {
                        try? MonitorDatabase.shared.markInitialSSHConfigBootstrapCompleted()
                        _ = try? MonitorDatabase.shared.writeManagedSSHConfigFile(for: [])
                        self.refreshNow()
                        if openMainOnReady {
                            self.onOpenMainInterfaceReady?()
                        }
                    }
                }
            } else {
                // Upgrading an existing DB: resolve concrete fields into SQLite + managed ssh_config once.
                Task { [weak self] in
                    guard let self else { return }
                    let report = await Task.detached(priority: .userInitiated) {
                        await SSHKeyMigrator.bootstrapAndMigrateFromUserSSHConfig(existingServers: initialServers)
                    }.value
                    do {
                        try MonitorDatabase.shared.saveSettingsAndServers(settings: initialSettings, servers: report.servers)
                        try MonitorDatabase.shared.markInitialSSHConfigBootstrapCompleted()
                        self.servers = report.servers
                    } catch {
                        fputs("[GlassMonitor] Initial ~/.ssh/config bootstrap error: \(error.localizedDescription)\n", stderr)
                    }
                    self.refreshNow()
                    if openMainOnReady {
                        self.onOpenMainInterfaceReady?()
                    }
                }
            }
        } else {
            _ = try? MonitorDatabase.shared.writeManagedSSHConfigFile(for: servers)
            refreshNow()
            if openMainOnReady {
                onOpenMainInterfaceReady?()
            }
        }
    }

    deinit {
        timer?.cancel()
    }

    func applyUpdated(servers: [ServerConfig], settings: AppSettings) {
        self.servers = servers
        self.settings = settings
        rescheduleTimer()
        refreshNow()
    }

    func syncServersMetadata(_ updatedServers: [ServerConfig]) {
        self.servers = updatedServers
    }

    func recalculateSnapshotTrafficFromDatabase() {
        guard !snapshot.isDemo else { return }
        let activeServers = servers.filter(\.enabled)
        let byId = Dictionary(uniqueKeysWithValues: servers.map { ($0.id, $0) })
        let updatedNodes: [ServerMetrics] = snapshot.nodes.map { n in
            let resetDay = byId[n.id]?.billingResetDay ?? n.billingResetDay
            let freshGB = MonitorDatabase.shared.queryCycleTrafficGB(
                serverId: n.id,
                resetDay: resetDay,
                mode: settings.trafficMode
            )
            return ServerMetrics(
                id: n.id,
                name: n.name,
                shortName: n.shortName,
                sshHost: n.sshHost,
                status: n.status,
                cpuPercent: n.cpuPercent,
                memPercent: n.memPercent,
                uploadBytesPerSec: n.uploadBytesPerSec,
                downloadBytesPerSec: n.downloadBytesPerSec,
                uptimeSeconds: n.uptimeSeconds,
                cycleTrafficGB: freshGB,
                quotaLimitGB: n.quotaLimitGB,
                billingResetDay: resetDay,
                latencyMs: n.latencyMs,
                tempCelsius: n.tempCelsius,
                isCore: n.isCore,
                errorMessage: n.errorMessage
            )
        }
        let quotas: [QuotaSummary] = activeServers.compactMap { cfg in
            guard cfg.showQuotaRing,
                  let lim = cfg.monthlyQuotaGB, lim.isFinite, lim > 0,
                  let node = updatedNodes.first(where: { $0.id == cfg.id }) else { return nil }
            return QuotaSummary(
                id: cfg.id,
                label: "\(cfg.name) 流量配额",
                shortLabel: "\(cfg.name) (\(cfg.billingResetDay)日)",
                usedGB: node.cycleTrafficGB,
                limitGB: lim
            )
        }
        let next = MonitorSnapshot(
            nodes: updatedNodes,
            quotas: quotas,
            updatedAt: snapshot.updatedAt,
            isDemo: false,
            refreshCount: snapshot.refreshCount
        )
        self.snapshot = next
        MonitorDatabase.shared.saveCachedSnapshot(next)
        onSnapshotUpdated?()
    }

    func setRefreshInterval(_ interval: RefreshInterval) {
        settings.refreshInterval = interval
        try? MonitorDatabase.shared.saveSettings(settings)
        rescheduleTimer()
    }

    /// Lock vault immediately on screen lock, session switch, or sleep (R-03: cancels in-flight refresh & blocks decryption).
    func lockVaultAndPause(screenLocked: Bool? = nil, displayAsleep: Bool? = nil) {
        if let sl = screenLocked { isScreenLocked = sl }
        if let da = displayAsleep { isDisplayAsleep = da }

        VaultCrypto.shared.lockVault()
        refreshTask?.cancel()
        refreshTask = nil
        isRefreshing = false
        timer?.cancel()
        timer = nil
        onVaultLocked?()

        lifecycleQueue.async {
            PrivateSSHAgent.shared.shutdown()
        }
    }

    /// Resume ONLY when both screen is unlocked AND display is awake (prevents pre-unlock wake from unlocking vault, R-03).
    func handleWakeOrUnlock(screenUnlocked: Bool = false, displayAwake: Bool = false) {
        if screenUnlocked { isScreenLocked = false }
        if displayAwake { isDisplayAsleep = false }
        guard !isPausedForSleepOrLock else { return }

        lifecycleQueue.async { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, !self.isPausedForSleepOrLock else { return }
                VaultCrypto.shared.unlockVault()
                self.rescheduleTimer()
                self.refreshNow()
            }
        }
    }

    func refreshNow() {
        guard !isRefreshing, !isPausedForSleepOrLock, !VaultCrypto.shared.isVaultLocked else { return }
        isRefreshing = true
        refreshCounter += 1
        let curServers = servers
        let curSettings = settings
        let count = refreshCounter

        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            let latest = await SSHTelemetryClient.shared.fetchSnapshot(
                servers: curServers,
                settings: curSettings,
                refreshCount: count
            )
            guard let self, !Task.isCancelled, !self.isPausedForSleepOrLock else { return }
            self.snapshot = latest
            self.isRefreshing = false
            self.onSnapshotUpdated?()
        }
    }

    private func rescheduleTimer() {
        timer?.cancel()
        timer = nil
        guard !isPausedForSleepOrLock else { return }

        let intervalSec = max(300, settings.refreshInterval.rawValue * 60)
        let t = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        t.schedule(
            deadline: .now() + .seconds(intervalSec),
            repeating: .seconds(intervalSec),
            leeway: .seconds(30)
        )
        t.setEventHandler { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, !self.isPausedForSleepOrLock else { return }
                self.refreshNow()
            }
        }
        t.resume()
        self.timer = t
    }

    private func setupLifecycleObservers() {
        let nc = NSWorkspace.shared.notificationCenter
        let onSleep: @Sendable (Notification) -> Void = { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.lockVaultAndPause(displayAsleep: true)
            }
        }
        let onLock: @Sendable (Notification) -> Void = { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.lockVaultAndPause(screenLocked: true)
            }
        }
        let onWake: @Sendable (Notification) -> Void = { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleWakeOrUnlock(displayAwake: true)
            }
        }
        let onUnlock: @Sendable (Notification) -> Void = { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleWakeOrUnlock(screenUnlocked: true)
            }
        }

        nc.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: onSleep)
        nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: onSleep)
        nc.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main, using: onLock)

        nc.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main, using: onWake)
        nc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main, using: onWake)
        nc.addObserver(forName: NSWorkspace.sessionDidBecomeActiveNotification, object: nil, queue: .main, using: onUnlock)

        let dnc = DistributedNotificationCenter.default()
        dnc.addObserver(forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: onLock)
        dnc.addObserver(forName: Notification.Name("com.apple.screenIsUnlocked"), object: nil, queue: .main, using: onUnlock)
    }
}

// MARK: - Pointer Tracking State

@MainActor
final class PointerTrackerState: ObservableObject {
    @Published var location: CGPoint? = nil
    @Published var isPointerInside: Bool = false
    @Published var isRefreshHovered: Bool = false
}

private final class PointerTrackingContainerView: NSView {
    private var trackingArea: NSTrackingArea?
    var onPointerChange: ((CGPoint?) -> Void)?

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = trackingArea { removeTrackingArea(existing) }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .mouseMoved, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingArea = area
    }

    private func swiftUIPoint(from event: NSEvent) -> CGPoint {
        let local = convert(event.locationInWindow, from: nil)
        return CGPoint(x: local.x, y: bounds.height - local.y)
    }

    override func mouseEntered(with event: NSEvent) { onPointerChange?(swiftUIPoint(from: event)) }
    override func mouseMoved(with event: NSEvent) { onPointerChange?(swiftUIPoint(from: event)) }
    override func mouseExited(with event: NSEvent) { onPointerChange?(nil) }
}

// MARK: - SwiftUI Card Content

private struct DesktopCardRootView: View {
    @ObservedObject var vm: GlassMonitorViewModel
    @ObservedObject var pointerState: PointerTrackerState
    let onOpenSettings: () -> Void
    let onChangeGlassStyle: (DesktopGlassStyle) -> Void
    let onChangeSize: (DesktopWidgetSize) -> Void
    let onToggleLock: () -> Void
    let onResetPosition: () -> Void

    var body: some View {
        Group {
            switch vm.widgetSize {
            case .medium:
                GlassMediumMonitorView(snapshot: vm.snapshot) { refreshButton }
            case .large:
                GlassLargeMonitorView(snapshot: vm.snapshot) { refreshButton }
            }
        }
        .coordinateSpace(name: "glassCard")
        .environment(\.glassPointerLocation, pointerState.location)
        .environment(\.glassPointerIntensity, pointerState.isPointerInside ? 1.0 : 0.0)
        .overlay {
            GeometryReader { geo in
                if let pt = pointerState.location, geo.size.width > 0, geo.size.height > 0 {
                    let center = UnitPoint(x: pt.x / geo.size.width, y: pt.y / geo.size.height)
                    let edgeInset = min(max(0, pt.x), max(0, geo.size.width - pt.x), max(0, pt.y), max(0, geo.size.height - pt.y))
                    let tEdge = min(max(Double(edgeInset / 18.0), 0), 1)
                    let edgeFactor = 0.42 + 0.58 * (tEdge * tEdge * (3 - 2 * tEdge))
                    let active = pointerState.isPointerInside
                    RoundedRectangle(cornerRadius: 28, style: .continuous)
                        .strokeBorder(
                            RadialGradient(
                                colors: [
                                    Color.white.opacity(0.68),
                                    Color.white.opacity(0.22),
                                    Color.clear
                                ],
                                center: center,
                                startRadius: 0,
                                endRadius: 155
                            ),
                            lineWidth: 1.25
                        )
                        .opacity(active ? edgeFactor : 0.0)
                        .animation(.easeOut(duration: active ? 0.26 : 0.36), value: active)
                        .allowsHitTesting(false)
                }
            }
        }
        .preferredColorScheme(.dark)
        .contextMenu {
            Button("立即刷新") { vm.refreshNow() }
            Button("管理主机与密钥库...") { onOpenSettings() }
            Divider()
            Menu("液态玻璃风格") {
                ForEach(DesktopGlassStyle.allCases, id: \.rawValue) { style in
                    Button { onChangeGlassStyle(style) } label: {
                        if vm.glassStyle == style { Label(style.title, systemImage: "checkmark") }
                        else { Text(style.title) }
                    }
                }
            }
            Menu("贴片尺寸") {
                ForEach(DesktopWidgetSize.allCases, id: \.rawValue) { sz in
                    Button { onChangeSize(sz) } label: {
                        if vm.widgetSize == sz { Label(sz.title, systemImage: "checkmark") }
                        else { Text(sz.title) }
                    }
                }
            }
            Menu("低频自动刷新周期") {
                ForEach(RefreshInterval.allCases) { interval in
                    Button { vm.setRefreshInterval(interval) } label: {
                        if vm.settings.refreshInterval == interval { Label(interval.displayName, systemImage: "checkmark") }
                        else { Text(interval.displayName) }
                    }
                }
            }
            Divider()
            Button(vm.isLocked ? "解锁拖动位置" : "锁定当前位置") { onToggleLock() }
            Button("重置到右上角") { onResetPosition() }
            Divider()
            Button("退出 Glass Monitor") { NSApp.terminate(nil) }
        }
    }

    @ViewBuilder
    private var refreshButton: some View {
        if #available(macOS 26.0, *) {
            Button { vm.refreshNow() } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 10.5, weight: .semibold))
                    .offset(y: -0.9)
                    .symbolEffect(.rotate, value: vm.refreshCounter)
                    .frame(width: 16, height: 16)
            }
            .buttonStyle(.glass)
            .buttonBorderShape(.circle)
            .controlSize(.small)
            .overlay {
                GeometryReader { geo in
                    let frame = geo.frame(in: .named("glassCard"))
                    let localPt = pointerState.location.map { CGPoint(x: $0.x - frame.minX, y: $0.y - frame.minY) }
                    if let lp = localPt, frame.width > 0, frame.height > 0 {
                        let dx = lp.x - frame.width * 0.5
                        let dy = lp.y - frame.height * 0.5
                        let dist = max(0, hypot(dx, dy) - min(frame.width, frame.height) * 0.5)
                        let raw = min(max(Double(1 - dist / 48), 0), 1)
                        let proximity = raw * raw * (3 - 2 * raw)
                        let active = pointerState.isPointerInside
                        let center = UnitPoint(x: lp.x / frame.width, y: lp.y / frame.height)
                        Circle()
                            .strokeBorder(
                                RadialGradient(
                                    colors: [
                                        Color.white.opacity(pointerState.isRefreshHovered ? 0.85 : 0.52),
                                        Color.white.opacity(pointerState.isRefreshHovered ? 0.25 : 0.10),
                                        Color.clear
                                    ],
                                    center: center,
                                    startRadius: 0,
                                    endRadius: 28
                                ),
                                lineWidth: pointerState.isRefreshHovered ? 1.15 : 0.85
                            )
                            .opacity(active ? proximity : 0.0)
                            .animation(.easeOut(duration: active ? 0.24 : 0.34), value: active)
                            .allowsHitTesting(false)
                    }
                }
            }
            .scaleEffect(pointerState.isRefreshHovered ? 1.07 : 1.0)
            .animation(.spring(response: 0.22, dampingFraction: 0.65), value: pointerState.isRefreshHovered)
            .onHover { pointerState.isRefreshHovered = $0 }
            .disabled(vm.isRefreshing)
        } else {
            Button { vm.refreshNow() } label: {
                RefreshIconFallbackLabel().opacity(vm.isRefreshing ? 0.45 : 1.0)
            }
            .buttonStyle(.plain)
            .disabled(vm.isRefreshing)
        }
    }
}

// MARK: - App Controller

private final class DesktopGlassPanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

@MainActor
final class GlassMonitorController: NSObject, NSApplicationDelegate, NSWindowDelegate {
    static let reopenNotificationName = Notification.Name("com.uplayyou.glassmonitor.openMainWindow")

    private let vm = GlassMonitorViewModel()
    private let pointerState = PointerTrackerState()
    private var panel: DesktopGlassPanel?
    private var glassViewRef: NSView?
    private var settingsWindow: NSWindow?
    private var settingsEditor: SettingsEditorViewModel?
    private var onboardingWindow: NSWindow?
    private var onboardingVM: OnboardingImportViewModel?
    private let silentBackgroundLaunch: Bool

    init(silentBackgroundLaunch: Bool) {
        self.silentBackgroundLaunch = silentBackgroundLaunch
        super.init()
    }

    nonisolated static func wasLaunchedAsLoginItem() -> Bool {
        let kCoreEventClass: AEEventClass = 0x61657674 // 'aevt'
        let kAEOpenApplication: AEEventID = 0x6F617070 // 'oapp'
        let keyAEPropData: AEKeyword = 0x70726F70      // 'prop'
        let keyAELaunchedAsLogInItem: DescType = 0x6C676974 // 'lgit'
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              event.eventClass == kCoreEventClass,
              event.eventID == kAEOpenApplication,
              let prop = event.paramDescriptor(forKeyword: keyAEPropData) else {
            return false
        }
        return prop.enumCodeValue == keyAELaunchedAsLogInItem
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let shouldStartSilently = silentBackgroundLaunch || Self.wasLaunchedAsLoginItem()
        NSApp.setActivationPolicy(.accessory)
        setupMainMenu()
        vm.onSnapshotUpdated = { [weak self] in
            self?.syncPanelSizeToContent(animated: true)
        }
        DistributedNotificationCenter.default().addObserver(
            forName: Self.reopenNotificationName,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.openMainInterface()
            }
        }
        vm.onVaultLocked = { [weak self] in
            self?.settingsEditor?.clearSensitiveState()
        }
        vm.onOnboardingCandidatesReady = { [weak self] candidates in
            self?.presentOnboardingWindow(candidates: candidates)
        }
        vm.onOpenMainInterfaceReady = { [weak self] in
            self?.openMainInterface()
        }
        NotificationCenter.default.addObserver(
            forName: NSApplication.didChangeScreenParametersNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.ensurePanelVisibleOnConnectedScreens()
            }
        }
        setupPanel()
        vm.startAfterLaunch(openMainOnReady: !shouldStartSilently)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainInterface()
        return true
    }

    func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
        buildQuickActionMenu(includeQuit: false)
    }

    func applicationWillTerminate(_ notification: Notification) {
        settingsEditor?.clearSensitiveState()
        GlassMonitorLifecycle.performCleanupOnce()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "Glass Monitor")
        let prefsItem = NSMenuItem(title: "管理主机与密钥库...", action: #selector(menuOpenSettings), keyEquivalent: ",")
        prefsItem.target = self
        appMenu.addItem(prefsItem)
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 Glass Monitor", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let fileMenuItem = NSMenuItem()
        let fileMenu = NSMenu(title: "文件")
        let refreshItem = NSMenuItem(title: "立即刷新", action: #selector(menuRefresh), keyEquivalent: "r")
        refreshItem.target = self
        fileMenu.addItem(refreshItem)
        fileMenu.addItem(.separator())
        let closeItem = NSMenuItem(title: "关闭窗口", action: #selector(menuCloseWindow(_:)), keyEquivalent: "w")
        closeItem.target = self
        fileMenu.addItem(closeItem)
        fileMenuItem.submenu = fileMenu
        mainMenu.addItem(fileMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = NSMenuItem(title: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redoItem)
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
    }

    private func currentTargetSize() -> CGSize {
        vm.widgetSize.cgSize(nodeCount: vm.snapshot.nodes.count, quotaCount: vm.snapshot.quotas.count)
    }

    private func defaultOrigin(for size: CGSize) -> CGPoint {
        let visible = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        return CGPoint(x: visible.maxX - size.width - 24, y: visible.maxY - size.height - 24)
    }

    private func clampedOrigin(_ candidate: CGPoint, for size: CGSize) -> CGPoint {
        let rect = NSRect(origin: candidate, size: size)
        let isVisibleOnAnyScreen = NSScreen.screens.contains { screen in
            let inter = screen.visibleFrame.intersection(rect)
            return !inter.isNull
                && inter.width >= min(80, size.width * 0.4)
                && inter.height >= min(48, size.height * 0.4)
        }
        if isVisibleOnAnyScreen {
            return candidate
        }
        let fallback = defaultOrigin(for: size)
        DesktopPrefs.savedOrigin = fallback
        return fallback
    }

    private func ensurePanelVisibleOnConnectedScreens() {
        guard let panel else { return }
        let safe = clampedOrigin(panel.frame.origin, for: panel.frame.size)
        if abs(safe.x - panel.frame.origin.x) >= 1 || abs(safe.y - panel.frame.origin.y) >= 1 {
            panel.setFrameOrigin(safe)
        }
    }

    private func setupPanel() {
        let size = currentTargetSize()
        let origin = DesktopPrefs.savedOrigin.map { clampedOrigin($0, for: size) } ?? defaultOrigin(for: size)
        let p = DesktopGlassPanel(
            contentRect: NSRect(origin: origin, size: size),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        p.level = NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.desktopIconWindow)) + 1)
        p.collectionBehavior = [.canJoinAllSpaces, .stationary, .ignoresCycle]
        p.isOpaque = false
        p.backgroundColor = .clear
        p.appearance = NSAppearance(named: .darkAqua)
        p.hasShadow = false
        p.hidesOnDeactivate = false
        p.canHide = false
        p.acceptsMouseMovedEvents = true
        p.isMovableByWindowBackground = !vm.isLocked
        p.delegate = self

        self.panel = p
        rebuildGlassContent()
        p.orderFront(nil)
    }

    private func rebuildGlassContent() {
        guard let panel else { return }
        let bounds = NSRect(origin: .zero, size: panel.frame.size)
        let rootView = DesktopCardRootView(
            vm: vm,
            pointerState: pointerState,
            onOpenSettings: { [weak self] in self?.openSettingsWindow() },
            onChangeGlassStyle: { [weak self] in self?.applyGlassStyle($0) },
            onChangeSize: { [weak self] in self?.applySize($0) },
            onToggleLock: { [weak self] in self?.toggleLock() },
            onResetPosition: { [weak self] in self?.resetPosition() }
        )

        let hosting = NSHostingView(rootView: rootView)
        hosting.frame = bounds
        hosting.autoresizingMask = [.width, .height]
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor

        let container = PointerTrackingContainerView(frame: bounds)
        container.autoresizingMask = [.width, .height]
        container.wantsLayer = true
        container.layer?.backgroundColor = NSColor.clear.cgColor
        container.onPointerChange = { [weak self] pt in
            guard let self else { return }
            if let pt {
                self.pointerState.location = pt
                if !self.pointerState.isPointerInside {
                    self.pointerState.isPointerInside = true
                }
            } else {
                if self.pointerState.isPointerInside {
                    self.pointerState.isPointerInside = false
                }
            }
        }

        if #available(macOS 26.0, *) {
            let glass = NSGlassEffectView(frame: bounds)
            glass.autoresizingMask = [.width, .height]
            glass.cornerRadius = 28
            glass.style = (vm.glassStyle == .clear) ? .clear : .regular
            glass.tintColor = nil
            #if compiler(>=6.4)
            if #available(macOS 27.0, *) { glass.effectIsInteractive = false }
            #endif
            glass.contentView = hosting
            container.addSubview(glass)
            self.glassViewRef = glass
        } else {
            let vfx = NSVisualEffectView(frame: bounds)
            vfx.autoresizingMask = [.width, .height]
            vfx.blendingMode = .behindWindow
            vfx.material = .hudWindow
            vfx.state = .active
            vfx.wantsLayer = true
            vfx.layer?.cornerRadius = 28
            vfx.layer?.masksToBounds = true
            vfx.addSubview(hosting)
            container.addSubview(vfx)
            self.glassViewRef = vfx
        }
        panel.contentView = container
    }

    private func syncPanelSizeToContent(animated: Bool) {
        guard let panel else { return }
        let target = currentTargetSize()
        let old = panel.frame
        if abs(old.width - target.width) < 1 && abs(old.height - target.height) < 1 { return }
        let newOrigin = CGPoint(x: old.origin.x, y: old.maxY - target.height)
        panel.setFrame(NSRect(origin: newOrigin, size: target), display: true, animate: animated)
        DesktopPrefs.savedOrigin = newOrigin
    }

    private func applyGlassStyle(_ style: DesktopGlassStyle) {
        vm.glassStyle = style
        DesktopPrefs.glassStyle = style
        if #available(macOS 26.0, *), let glass = glassViewRef as? NSGlassEffectView {
            glass.style = (style == .clear) ? .clear : .regular
        } else {
            rebuildGlassContent()
        }
    }

    private func applySize(_ sz: DesktopWidgetSize) {
        vm.widgetSize = sz
        DesktopPrefs.widgetSize = sz
        syncPanelSizeToContent(animated: true)
    }

    private func toggleLock() {
        vm.isLocked.toggle()
        DesktopPrefs.isLocked = vm.isLocked
        panel?.isMovableByWindowBackground = !vm.isLocked
    }

    private func resetPosition() {
        guard let panel else { return }
        let origin = defaultOrigin(for: panel.frame.size)
        panel.setFrameOrigin(origin)
        DesktopPrefs.savedOrigin = origin
    }

    func windowDidMove(_ notification: Notification) {
        if let win = notification.object as? NSWindow, win === panel {
            DesktopPrefs.savedOrigin = win.frame.origin
        }
    }

    func windowWillClose(_ notification: Notification) {
        if let win = notification.object as? NSWindow, win === settingsWindow {
            settingsEditor?.isWindowVisible = false
            settingsEditor?.clearSensitiveState()
            syncActivationPolicyAfterWindowClose()
        } else if let win = notification.object as? NSWindow, win === onboardingWindow {
            onboardingWindow = nil
            onboardingVM = nil
            if !MonitorDatabase.shared.hasCompletedInitialSSHConfigBootstrap() {
                try? MonitorDatabase.shared.markInitialSSHConfigBootstrapCompleted()
                _ = try? MonitorDatabase.shared.writeManagedSSHConfigFile(for: vm.servers)
                vm.refreshNow()
            }
            syncActivationPolicyAfterWindowClose()
        }
    }

    private func promoteToRegularDockApp() {
        if NSApp.activationPolicy() != .regular {
            NSApp.setActivationPolicy(.regular)
        }
        NSApp.unhide(nil)
    }

    private func presentWindowOnActiveSpace(_ win: NSWindow) {
        promoteToRegularDockApp()
        DispatchQueue.main.async { [weak win] in
            guard let win else { return }
            if NSApp.activationPolicy() != .regular {
                NSApp.setActivationPolicy(.regular)
            }
            NSApp.unhide(nil)
            if win.isMiniaturized {
                win.deminiaturize(nil)
            }
            var addedMoveToActiveSpace = false
            if !win.isOnActiveSpace {
                if win.isVisible {
                    win.orderOut(nil)
                }
                if !win.collectionBehavior.contains(.moveToActiveSpace) {
                    win.collectionBehavior.insert(.moveToActiveSpace)
                    addedMoveToActiveSpace = true
                }
            }
            win.orderFrontRegardless()
            NSApp.activate(ignoringOtherApps: true)
            win.makeKeyAndOrderFront(nil)

            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(45)) { [weak win] in
                guard let win else { return }
                if addedMoveToActiveSpace {
                    win.collectionBehavior.remove(.moveToActiveSpace)
                }
                if win.isVisible && (!NSApp.isActive || !win.isKeyWindow) {
                    win.orderFrontRegardless()
                    NSApp.activate(ignoringOtherApps: true)
                    win.makeKeyAndOrderFront(nil)
                }
            }
        }
    }

    private func syncActivationPolicyAfterWindowClose() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let hasVisibleMainUI = (self.settingsWindow?.isVisible == true) || (self.onboardingWindow?.isVisible == true)
            if hasVisibleMainUI {
                if NSApp.activationPolicy() != .regular {
                    NSApp.setActivationPolicy(.regular)
                }
            } else {
                if NSApp.activationPolicy() != .accessory {
                    NSApp.setActivationPolicy(.accessory)
                }
                if NSApp.isActive {
                    NSApp.deactivate()
                }
                self.panel?.orderFront(nil)
            }
        }
    }

    private func openMainInterface() {
        if let ob = onboardingWindow, ob.isVisible {
            presentWindowOnActiveSpace(ob)
            return
        }
        openSettingsWindow()
    }

    private func installFrostedContent<V: View>(_ rootView: V, in window: NSWindow) {
        let contentBounds = window.contentRect(forFrameRect: window.frame)
        let vfx = NSVisualEffectView(frame: NSRect(origin: .zero, size: contentBounds.size))
        vfx.material = .hudWindow
        vfx.blendingMode = .behindWindow
        vfx.state = .active
        vfx.autoresizingMask = [.width, .height]
        window.contentView = vfx

        let hosting = NSHostingView(rootView: rootView)
        hosting.translatesAutoresizingMaskIntoConstraints = false
        hosting.sizingOptions = []
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor
        vfx.addSubview(hosting)

        if let guide = window.contentLayoutGuide as? NSLayoutGuide {
            NSLayoutConstraint.activate([
                hosting.topAnchor.constraint(equalTo: guide.topAnchor),
                hosting.leadingAnchor.constraint(equalTo: guide.leadingAnchor),
                hosting.trailingAnchor.constraint(equalTo: guide.trailingAnchor),
                hosting.bottomAnchor.constraint(equalTo: guide.bottomAnchor)
            ])
        } else {
            NSLayoutConstraint.activate([
                hosting.topAnchor.constraint(equalTo: vfx.safeAreaLayoutGuide.topAnchor),
                hosting.leadingAnchor.constraint(equalTo: vfx.leadingAnchor),
                hosting.trailingAnchor.constraint(equalTo: vfx.trailingAnchor),
                hosting.bottomAnchor.constraint(equalTo: vfx.bottomAnchor)
            ])
        }
    }

    private func presentOnboardingWindow(candidates: [DiscoveredSSHHostCandidate]) {
        if let existing = onboardingWindow {
            presentWindowOnActiveSpace(existing)
            return
        }

        let obVM = OnboardingImportViewModel(
            candidates: candidates,
            existingHostKeys: [],
            isFirstLaunch: true,
            onConfirm: { [weak self] selectedItems, migrateKeys, importFingerprints, openSettingsAfter in
                guard let self else { return }
                let curSettings = self.vm.settings
                var ordered = selectedItems.map(\.server)
                for i in ordered.indices {
                    ordered[i].sortOrder = i
                    ordered[i].isCore = i < 4
                }
                let candidateFPs = selectedItems.flatMap(\.detectedFingerprints)
                let snapshotList = ordered
                Task { [weak self] in
                    guard let self else { return }
                    let finalServers: [ServerConfig]
                    var newlyImportedKeys = 0
                    var linkedServers = 0
                    if migrateKeys {
                        let report = await Task.detached(priority: .userInitiated) {
                            await SSHKeyMigrator.migrateKeysForServers(snapshotList)
                        }.value
                        finalServers = report.servers
                        newlyImportedKeys = report.newlyImportedKeys
                        linkedServers = report.linkedServers
                    } else {
                        finalServers = snapshotList
                    }

                    var importedFPs = 0
                    do {
                        try MonitorDatabase.shared.saveSettingsAndServers(settings: curSettings, servers: finalServers)
                        if importFingerprints && !candidateFPs.isEmpty {
                            importedFPs = try await Task.detached(priority: .userInitiated) {
                                try SSHKeyMigrator.importKnownHostsFingerprints(candidateFPs)
                            }.value
                        }
                        try MonitorDatabase.shared.markInitialSSHConfigBootstrapCompleted()
                    } catch {
                        self.onboardingVM?.isBusy = false
                        self.onboardingVM?.statusText = "保存失败：\(error.localizedDescription)"
                        return
                    }

                    self.onboardingWindow?.close()
                    self.onboardingWindow = nil
                    self.onboardingVM = nil

                    self.vm.applyUpdated(servers: finalServers, settings: curSettings)

                    if openSettingsAfter {
                        self.openSettingsWindow()
                        self.settingsEditor?.statusMessage = "已导入 \(finalServers.count) 台主机、加密迁移 \(newlyImportedKeys) 把私钥（关联 \(linkedServers) 台）、导入 \(importedFPs) 条主机指纹"
                    } else {
                        self.syncActivationPolicyAfterWindowClose()
                    }
                }
            },
            onCancel: { [weak self] in
                guard let self else { return }
                try? MonitorDatabase.shared.markInitialSSHConfigBootstrapCompleted()
                _ = try? MonitorDatabase.shared.writeManagedSSHConfigFile(for: self.vm.servers)
                self.onboardingWindow?.close()
                self.onboardingWindow = nil
                self.onboardingVM = nil
                self.vm.refreshNow()
                self.syncActivationPolicyAfterWindowClose()
            }
        )
        self.onboardingVM = obVM

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 580, height: 540),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.title = "Glass Monitor · 首次启动引导"
        win.titlebarAppearsTransparent = true
        win.isOpaque = false
        win.backgroundColor = .clear
        win.minSize = NSSize(width: 560, height: 500)
        win.center()
        win.isReleasedWhenClosed = false
        win.delegate = self
        installFrostedContent(OnboardingImportView(vm: obVM), in: win)
        self.onboardingWindow = win

        presentWindowOnActiveSpace(win)
    }

    func windowDidResignKey(_ notification: Notification) {
        if let win = notification.object as? NSWindow, win === settingsWindow {
            settingsEditor?.handleWindowResignKey()
        }
    }

    private func openSettingsWindow() {
        if let existing = settingsWindow {
            settingsEditor?.reloadFromDatabase()
            settingsEditor?.isWindowVisible = true
            presentWindowOnActiveSpace(existing)
            return
        }

        let editor = SettingsEditorViewModel(
            servers: MonitorDatabase.shared.loadServers(),
            settings: MonitorDatabase.shared.loadSettings()
        ) { [weak self] servers, settings in
            self?.vm.applyUpdated(servers: servers, settings: settings)
        }
        editor.isWindowVisible = true
        editor.onBringWindowToFront = { [weak self] in
            if let win = self?.settingsWindow {
                self?.presentWindowOnActiveSpace(win)
            }
        }
        editor.onServersMutatedInPlace = { [weak self] latestServers in
            self?.vm.syncServersMetadata(latestServers)
        }
        editor.onTrafficReset = { [weak self] in
            self?.vm.recalculateSnapshotTrafficFromDatabase()
        }
        self.settingsEditor = editor

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 920, height: 640),
            styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.title = "Glass Monitor · 主机与加密密钥库"
        win.titlebarAppearsTransparent = true
        win.isOpaque = false
        win.backgroundColor = .clear
        win.minSize = NSSize(width: 900, height: 610)
        win.center()
        win.isReleasedWhenClosed = false
        win.hidesOnDeactivate = false
        win.delegate = self
        installFrostedContent(SettingsRootView(editor: editor), in: win)
        self.settingsWindow = win

        presentWindowOnActiveSpace(win)
    }

    private func buildQuickActionMenu(includeQuit: Bool) -> NSMenu {
        let menu = NSMenu()
        let refreshItem = NSMenuItem(title: "立即刷新", action: #selector(menuRefresh), keyEquivalent: "")
        refreshItem.target = self
        menu.addItem(refreshItem)

        let settingsItem = NSMenuItem(title: "管理主机与密钥库...", action: #selector(menuOpenSettings), keyEquivalent: "")
        settingsItem.target = self
        menu.addItem(settingsItem)
        menu.addItem(.separator())

        for style in DesktopGlassStyle.allCases {
            let it = NSMenuItem(title: style.title, action: #selector(menuSelectGlass(_:)), keyEquivalent: "")
            it.target = self
            it.representedObject = style.rawValue
            it.state = (vm.glassStyle == style) ? .on : .off
            menu.addItem(it)
        }
        menu.addItem(.separator())

        for sz in DesktopWidgetSize.allCases {
            let it = NSMenuItem(title: sz.title, action: #selector(menuSelectSize(_:)), keyEquivalent: "")
            it.target = self
            it.representedObject = sz.rawValue
            it.state = (vm.widgetSize == sz) ? .on : .off
            menu.addItem(it)
        }
        menu.addItem(.separator())

        for interval in RefreshInterval.allCases {
            let it = NSMenuItem(title: "每 \(interval.displayName) 自动刷新", action: #selector(menuSelectInterval(_:)), keyEquivalent: "")
            it.target = self
            it.tag = interval.rawValue
            it.state = (vm.settings.refreshInterval == interval) ? .on : .off
            menu.addItem(it)
        }
        menu.addItem(.separator())

        let lockItem = NSMenuItem(title: vm.isLocked ? "解锁拖动位置" : "锁定当前位置", action: #selector(menuToggleLock), keyEquivalent: "")
        lockItem.target = self
        menu.addItem(lockItem)

        let resetItem = NSMenuItem(title: "重置到桌面右上角", action: #selector(menuResetPos), keyEquivalent: "")
        resetItem.target = self
        menu.addItem(resetItem)

        if includeQuit {
            menu.addItem(.separator())
            let quitItem = NSMenuItem(title: "退出 Glass Monitor", action: #selector(menuQuit), keyEquivalent: "")
            quitItem.target = self
            menu.addItem(quitItem)
        }
        return menu
    }

    @objc private func menuRefresh() { vm.refreshNow() }
    @objc private func menuOpenSettings() { openSettingsWindow() }
    @objc private func menuToggleLock() { toggleLock() }
    @objc private func menuResetPos() { resetPosition() }
    @objc private func menuQuit() { NSApp.terminate(nil) }

    @objc private func menuCloseWindow(_ sender: Any?) {
        if let ob = onboardingWindow, ob.isVisible {
            if ob.attachedSheet == nil {
                ob.performClose(sender)
            }
            return
        }
        if let sw = settingsWindow, sw.isVisible {
            if sw.attachedSheet != nil {
                if let pSheet = settingsEditor?.passphraseSheetVM, !pSheet.isSubmitting {
                    pSheet.cancel()
                    return
                }
                if let iSheet = settingsEditor?.importSheetVM, !iSheet.isBusy {
                    iSheet.cancel()
                    return
                }
                return
            }
            sw.performClose(sender)
            return
        }
        NSApp.keyWindow?.performClose(sender)
    }

    @objc private func menuSelectGlass(_ sender: NSMenuItem) {
        if let raw = sender.representedObject as? String, let style = DesktopGlassStyle(rawValue: raw) {
            applyGlassStyle(style)
        }
    }

    @objc private func menuSelectSize(_ sender: NSMenuItem) {
        if let raw = sender.representedObject as? String, let sz = DesktopWidgetSize(rawValue: raw) {
            applySize(sz)
        }
    }

    @objc private func menuSelectInterval(_ sender: NSMenuItem) {
        if let interval = RefreshInterval(rawValue: sender.tag) {
            vm.setRefreshInterval(interval)
        }
    }
}

enum GlassMonitorLifecycle {
    private static let lock = NSLock()
    private static var didCleanup = false
    private static var signalSources: [DispatchSourceSignal] = []

    static func installSignalHandlers() {
        for sig in [SIGTERM, SIGINT, SIGHUP] {
            Darwin.signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .global(qos: .userInitiated))
            src.setEventHandler {
                performCleanupOnce()
                Darwin._exit(0)
            }
            src.resume()
            lock.withLock {
                signalSources.append(src)
            }
        }
    }

    static func performCleanupOnce() {
        let shouldRun: Bool = lock.withLock {
            if didCleanup { return false }
            didCleanup = true
            return true
        }
        guard shouldRun else { return }
        VaultCrypto.shared.lockVault()
        PrivateSSHAgent.shared.shutdown()
        MonitorDatabase.shared.checkpointForShutdown()
        SecureFS.cleanupInstanceRuntimeDirectory()
    }
}

@_silgen_name("ptrace")
private func gm_sys_ptrace(_ request: CInt, _ pid: pid_t, _ addr: UnsafeMutableRawPointer?, _ data: CInt) -> CInt

@main
enum GlassMonitorMain {
    private static func hardenProcessRuntime() {
        Darwin.signal(SIGPIPE, SIG_IGN)
        var zeroCore = rlimit(rlim_cur: 0, rlim_max: 0)
        _ = setrlimit(RLIMIT_CORE, &zeroCore)
        #if !DEBUG
        let ptDenyAttach: CInt = 31 // PT_DENY_ATTACH
        _ = gm_sys_ptrace(ptDenyAttach, 0, nil, 0)
        #endif
    }

    static func main() {
        hardenProcessRuntime()
        if CommandLine.arguments.contains("--migrate-keys") {
            SecureFS.acquireInstanceRuntimeLock()
            GlassMonitorLifecycle.installSignalHandlers()
            let sem = DispatchSemaphore(value: 0)
            var exitCode: Int32 = 0
            Task.detached {
                let settings = MonitorDatabase.shared.loadSettings()
                let servers = MonitorDatabase.shared.loadServers()
                let report = await SSHKeyMigrator.bootstrapAndMigrateFromUserSSHConfig(existingServers: servers)
                do {
                    try MonitorDatabase.shared.saveSettingsAndServers(settings: settings, servers: report.servers)
                    try MonitorDatabase.shared.markInitialSSHConfigBootstrapCompleted()
                    print("MIGRATED_KEYS=\(report.newlyImportedKeys) LINKED_SERVERS=\(report.linkedServers) SKIPPED=\(report.skippedReasons.count)")
                    for s in report.skippedReasons {
                        fputs("SKIPPED: \(s)\n", stderr)
                    }
                } catch {
                    fputs("MIGRATION_SAVE_ERROR: \(error.localizedDescription)\n", stderr)
                    exitCode = 1
                }
                sem.signal()
            }
            sem.wait()
            GlassMonitorLifecycle.performCleanupOnce()
            exit(exitCode)
        }

        let args = Set(CommandLine.arguments.dropFirst())
        let silentBackgroundLaunch = args.contains("--background") || args.contains("--silent")
        guard SecureFS.acquireSingleAppInstanceLock() else {
            if !silentBackgroundLaunch {
                DistributedNotificationCenter.default().postNotificationName(
                    GlassMonitorController.reopenNotificationName,
                    object: nil,
                    userInfo: nil,
                    deliverImmediately: true
                )
                usleep(35_000)
            }
            exit(0)
        }
        SecureFS.acquireInstanceRuntimeLock()
        GlassMonitorLifecycle.installSignalHandlers()
        DispatchQueue.global(qos: .utility).async {
            SecureFS.reapStaleRuntimeArtifacts()
        }

        let app = NSApplication.shared
        let delegate = GlassMonitorController(silentBackgroundLaunch: silentBackgroundLaunch)
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
        GlassMonitorLifecycle.performCleanupOnce()
    }
}
