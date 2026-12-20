import SwiftUI

// MARK: - Palette

public enum MetricColors {
    public static func cpu(_ percent: Double, muted: Bool) -> Color {
        if muted { return .secondary.opacity(0.35) }
        if percent >= 80 { return .red }
        if percent >= 60 { return .orange }
        return .green
    }

    public static func mem(_ percent: Double, muted: Bool) -> Color {
        if muted { return .secondary.opacity(0.35) }
        if percent >= 85 { return .red }
        if percent >= 65 { return .orange }
        return .cyan
    }

    public static func quota(_ quota: QuotaSummary) -> Color {
        if quota.isCritical { return .red }
        if quota.isWarning { return .orange }
        return .blue
    }

    public static func statusDot(_ status: ServerStatus) -> Color {
        switch status {
        case .online: return .green
        case .disabled: return .secondary.opacity(0.65)
        case .offline: return .red
        }
    }

    public static func latency(_ ms: Double) -> Color {
        if ms >= 120 { return .red }
        if ms >= 55 { return .orange }
        return .green
    }

    public static func temp(_ celsius: Double) -> Color {
        if celsius >= 70 { return .red }
        if celsius >= 55 { return .orange }
        return .mint
    }
}

// MARK: - Thin Progress Bar

public struct ThinMetricBar: View {
    public let progress: Double
    public let tint: Color
    public let height: CGFloat

    public init(progress: Double, tint: Color, height: CGFloat = 4) {
        self.progress = min(max(progress, 0), 1)
        self.tint = tint
        self.height = height
    }

    public var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(Color.primary.opacity(0.11))
                Capsule()
                    .fill(tint.gradient)
                    .frame(width: max(geo.size.width * progress, progress > 0 ? height : 0))
            }
        }
        .frame(height: height)
    }
}

// MARK: - Pointer Environment for Cursor-Following Liquid Glass Border Glow

private struct GlassPointerLocationKey: EnvironmentKey {
    static let defaultValue: CGPoint? = nil
}

private struct GlassPointerIntensityKey: EnvironmentKey {
    static let defaultValue: Double = 0.0
}

public extension EnvironmentValues {
    var glassPointerLocation: CGPoint? {
        get { self[GlassPointerLocationKey.self] }
        set { self[GlassPointerLocationKey.self] = newValue }
    }

    var glassPointerIntensity: Double {
        get { self[GlassPointerIntensityKey.self] }
        set { self[GlassPointerIntensityKey.self] = newValue }
    }
}

private func smoothstep01(_ x: CGFloat) -> Double {
    let t = min(max(Double(x), 0), 1)
    return t * t * (3 - 2 * t)
}

private struct LiquidGlassCardModifier: ViewModifier {
    @Environment(\.glassPointerLocation) private var pointer
    @Environment(\.glassPointerIntensity) private var pointerIntensity
    let cornerRadius: CGFloat
    let isMuted: Bool

    func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(Color.white.opacity(isMuted ? 0.035 : 0.075))
            )
            .overlay {
                GeometryReader { geo in
                    let frame = geo.frame(in: .named("glassCard"))
                    let localPt = pointer.map { CGPoint(x: $0.x - frame.minX, y: $0.y - frame.minY) }

                    ZStack {
                        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                            .strokeBorder(Color.white.opacity(isMuted ? 0.06 : 0.14), lineWidth: 0.55)

                        if let lp = localPt, frame.width > 0, frame.height > 0 {
                            let dx = max(0, max(-lp.x, lp.x - frame.width))
                            let dy = max(0, max(-lp.y, lp.y - frame.height))
                            let dist = hypot(dx, dy)
                            let proximity: Double = {
                                if dist > 0 {
                                    return 0.56 * smoothstep01(1 - dist / 100)
                                } else {
                                    let inset = min(lp.x, frame.width - lp.x, lp.y, frame.height - lp.y)
                                    return 0.56 + 0.44 * smoothstep01(inset / 16)
                                }
                            }()
                            let center = UnitPoint(x: lp.x / frame.width, y: lp.y / frame.height)
                            let radius = 66 + 30 * proximity
                            let strokeWidth = 0.78 + 0.24 * proximity

                            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                                .strokeBorder(
                                    RadialGradient(
                                        colors: [
                                            Color.white.opacity(0.60),
                                            Color.white.opacity(0.18),
                                            Color.clear
                                        ],
                                        center: center,
                                        startRadius: 0,
                                        endRadius: radius
                                    ),
                                    lineWidth: strokeWidth
                                )
                                .opacity(proximity * pointerIntensity)
                                .animation(
                                    .easeOut(duration: pointerIntensity > 0.5 ? 0.26 : 0.36),
                                    value: pointerIntensity
                                )
                        }
                    }
                    .allowsHitTesting(false)
                }
            }
    }
}

// MARK: - Fallback Refresh Icon Label

public struct RefreshIconFallbackLabel: View {
    public init() {}

    public var body: some View {
        Image(systemName: "arrow.clockwise")
            .font(.system(size: 10.5, weight: .semibold))
            .offset(y: -0.9)
            .foregroundStyle(.primary.opacity(0.85))
            .frame(width: 22, height: 22)
            .background(Circle().fill(Color.primary.opacity(0.10)))
            .overlay(Circle().strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5))
    }
}

// MARK: - Large View (All Nodes)

public struct GlassLargeMonitorView<RefreshControl: View>: View {
    public let snapshot: MonitorSnapshot
    private let refreshControl: () -> RefreshControl

    public init(
        snapshot: MonitorSnapshot,
        @ViewBuilder refreshControl: @escaping () -> RefreshControl
    ) {
        self.snapshot = snapshot
        self.refreshControl = refreshControl
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 4.5) {
            headerBar
                .padding(.horizontal, 2)

            Rectangle()
                .fill(Color.primary.opacity(0.10))
                .frame(height: 0.5)
                .padding(.horizontal, 2)

            VStack(spacing: 3.5) {
                ForEach(snapshot.nodes) { node in
                    LargeNodeRowView(node: node)
                }
            }
            .frame(maxHeight: .infinity, alignment: .center)

            if !snapshot.quotas.isEmpty {
                Rectangle()
                    .fill(Color.primary.opacity(0.10))
                    .frame(height: 0.5)
                    .padding(.horizontal, 2)

                VStack(spacing: 5.5) {
                    ForEach(snapshot.quotas) { q in
                        QuotaFooterView(quota: q, compact: false)
                    }
                }
                .padding(.horizontal, 6)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 14)
        .padding(.bottom, 15)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private var headerBar: some View {
        HStack(spacing: 5.5) {
            ZStack {
                Circle()
                    .fill((snapshot.isDemo ? Color.blue : Color.green).opacity(0.28))
                    .frame(width: 11, height: 11)
                Circle()
                    .fill(snapshot.isDemo ? Color.blue : Color.green)
                    .frame(width: 6, height: 6)
            }

            Text("Glass Monitor")
                .font(.system(size: 12, weight: .semibold, design: .rounded))
                .foregroundStyle(.primary)
                .lineLimit(1)

            Text(snapshot.isDemo ? "示例" : "\(snapshot.onlineCount)/\(snapshot.totalCount) 在线")
                .font(.system(size: 9.5, weight: .medium, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(snapshot.isDemo ? Color.cyan : Color.green)
                .padding(.horizontal, 5.5)
                .padding(.vertical, 1.5)
                .background(Capsule().fill((snapshot.isDemo ? Color.cyan : Color.green).opacity(0.14)))

            Spacer(minLength: 3)

            Text(MonitorFormatters.timeString(snapshot.updatedAt))
                .font(.system(size: 9.5, weight: .regular, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .lineLimit(1)

            refreshControl()
        }
    }
}

private struct LargeNodeRowView: View {
    let node: ServerMetrics

    private var isInactive: Bool { node.status != .online }

    var body: some View {
        HStack(spacing: 6) {
            HStack(spacing: 5.5) {
                Circle()
                    .fill(MetricColors.statusDot(node.status))
                    .frame(width: 6.5, height: 6.5)

                VStack(alignment: .leading, spacing: 1.5) {
                    Text(node.name)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(isInactive ? Color.secondary : Color.primary)
                        .lineLimit(1)

                    if isInactive {
                        Text("离线 / 超时")
                            .font(.system(size: 8.5, weight: .medium))
                            .foregroundStyle(.secondary.opacity(0.8))
                            .lineLimit(1)
                    } else {
                        Text("up \(MonitorFormatters.uptime(node.uptimeSeconds))")
                            .font(.system(size: 8.8, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VStack(alignment: .trailing, spacing: 2) {
                if isInactive {
                    if let ms = node.latencyMs {
                        Text(MonitorFormatters.latency(ms))
                            .font(.system(size: 8.8, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary.opacity(0.75))
                    } else {
                        Text("--")
                            .font(.system(size: 9, weight: .medium, design: .monospaced))
                            .foregroundStyle(.secondary.opacity(0.55))
                    }
                    Text(MonitorFormatters.totalGB(node.cycleTrafficGB))
                        .font(.system(size: 8.5, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(.secondary.opacity(0.55))
                } else {
                    if let t = node.tempCelsius {
                        Text(MonitorFormatters.temp(t))
                            .font(.system(size: 8.8, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(MetricColors.temp(t))
                            .lineLimit(1)
                    } else if let ms = node.latencyMs {
                        Text(MonitorFormatters.latency(ms))
                            .font(.system(size: 8.8, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(MetricColors.latency(ms))
                            .lineLimit(1)
                    } else {
                        Text("--")
                            .font(.system(size: 8.8, weight: .medium, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }

                    Text(MonitorFormatters.totalGB(node.cycleTrafficGB))
                        .font(.system(size: 8.5, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .frame(width: 44, alignment: .trailing)

            VStack(spacing: 3.5) {
                metricLine(
                    label: "C",
                    percent: isInactive ? nil : node.cpuPercent,
                    tint: MetricColors.cpu(node.cpuPercent, muted: isInactive)
                )
                metricLine(
                    label: "M",
                    percent: isInactive ? nil : node.memPercent,
                    tint: MetricColors.mem(node.memPercent ?? 0, muted: isInactive || node.memPercent == nil)
                )
            }
            .frame(width: 90)

            VStack(alignment: .trailing, spacing: 1.5) {
                if isInactive {
                    Text("OFFLINE")
                        .font(.system(size: 7.8, weight: .bold, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2.5)
                        .background(Capsule().fill(Color.primary.opacity(0.10)))
                } else {
                    HStack(spacing: 2) {
                        Text("↑")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.orange.opacity(0.92))
                        Text(MonitorFormatters.speed(node.uploadBytesPerSec))
                            .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(Color.primary.opacity(0.9))
                    }
                    HStack(spacing: 2) {
                        Text("↓")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.cyan.opacity(0.95))
                        Text(MonitorFormatters.speed(node.downloadBytesPerSec))
                            .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(Color.primary.opacity(0.9))
                    }
                }
            }
            .frame(width: 52, alignment: .trailing)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3.8)
        .modifier(LiquidGlassCardModifier(cornerRadius: 12, isMuted: isInactive))
        .opacity(isInactive ? 0.64 : 1.0)
    }

    private func metricLine(label: String, percent: Double?, tint: Color) -> some View {
        HStack(spacing: 3.5) {
            Text(label)
                .font(.system(size: 8, weight: .semibold, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(width: 8, alignment: .leading)

            ThinMetricBar(progress: (percent ?? 0) / 100.0, tint: tint, height: 3.8)

            Text(percent.map(MonitorFormatters.percent) ?? "--")
                .font(.system(size: 8.5, weight: .medium, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(percent == nil ? Color.secondary : Color.primary.opacity(0.9))
                .frame(width: 23, alignment: .trailing)
        }
    }
}

// MARK: - Medium View (2x2 Core Nodes)

public struct GlassMediumMonitorView<RefreshControl: View>: View {
    public let snapshot: MonitorSnapshot
    private let refreshControl: () -> RefreshControl

    private let columns = [
        GridItem(.flexible(), spacing: 7),
        GridItem(.flexible(), spacing: 7),
    ]

    public init(
        snapshot: MonitorSnapshot,
        @ViewBuilder refreshControl: @escaping () -> RefreshControl
    ) {
        self.snapshot = snapshot
        self.refreshControl = refreshControl
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 5) {
                Circle()
                    .fill(snapshot.isDemo ? Color.blue : Color.green)
                    .frame(width: 6, height: 6)

                Text("Glass Monitor")
                    .font(.system(size: 11.5, weight: .semibold, design: .rounded))
                    .foregroundStyle(.primary)

                Text(snapshot.isDemo ? "示例" : "\(snapshot.onlineCount)/\(snapshot.totalCount) 在线")
                    .font(.system(size: 9.5, weight: .medium, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(snapshot.isDemo ? Color.cyan : Color.green)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(Capsule().fill((snapshot.isDemo ? Color.cyan : Color.green).opacity(0.14)))

                Spacer(minLength: 4)

                Text(MonitorFormatters.timeString(snapshot.updatedAt))
                    .font(.system(size: 9, weight: .regular, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)

                refreshControl()
            }
            .padding(.horizontal, 3)

            LazyVGrid(columns: columns, spacing: 5.5) {
                ForEach(snapshot.coreNodes) { node in
                    MediumCoreNodeCard(node: node)
                }
            }
            .frame(maxHeight: .infinity, alignment: .center)

            if let quota = snapshot.quota {
                QuotaFooterView(quota: quota, compact: true)
                    .padding(.horizontal, 6)
            }
        }
        .padding(.horizontal, 15)
        .padding(.top, 12)
        .padding(.bottom, 13)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

private struct MediumCoreNodeCard: View {
    let node: ServerMetrics

    private var isOffline: Bool { node.status != .online }

    var body: some View {
        VStack(alignment: .leading, spacing: 3.5) {
            HStack(spacing: 4) {
                Circle()
                    .fill(MetricColors.statusDot(node.status))
                    .frame(width: 5.5, height: 5.5)

                Text(node.shortName)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                Spacer(minLength: 2)

                Text(isOffline ? "OFF" : "up \(MonitorFormatters.uptime(node.uptimeSeconds, compact: true))")
                    .font(.system(size: 8, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            HStack(spacing: 6) {
                HStack(spacing: 3) {
                    Text("C")
                        .font(.system(size: 7.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.secondary)
                    ThinMetricBar(
                        progress: (isOffline ? 0 : node.cpuPercent) / 100.0,
                        tint: MetricColors.cpu(node.cpuPercent, muted: isOffline),
                        height: 3.5
                    )
                    Text(isOffline ? "--" : MonitorFormatters.percent(node.cpuPercent))
                        .font(.system(size: 8, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(isOffline ? Color.secondary : Color.primary.opacity(0.88))
                        .frame(width: 21, alignment: .trailing)
                }

                HStack(spacing: 3) {
                    Text("M")
                        .font(.system(size: 7.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.secondary)
                    ThinMetricBar(
                        progress: (isOffline ? 0 : (node.memPercent ?? 0)) / 100.0,
                        tint: MetricColors.mem(node.memPercent ?? 0, muted: isOffline || node.memPercent == nil),
                        height: 3.5
                    )
                    Text((isOffline || node.memPercent == nil) ? "--" : MonitorFormatters.percent(node.memPercent!))
                        .font(.system(size: 8, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle((isOffline || node.memPercent == nil) ? Color.secondary : Color.primary.opacity(0.88))
                        .frame(width: 21, alignment: .trailing)
                }
            }

            HStack(spacing: 8) {
                HStack(spacing: 2) {
                    Text("↑")
                        .font(.system(size: 8, weight: .bold))
                        .foregroundStyle(.orange.opacity(0.92))
                    Text(MonitorFormatters.speed(node.uploadBytesPerSec))
                        .font(.system(size: 8.2, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(Color.primary.opacity(0.86))
                }
                HStack(spacing: 2) {
                    Text("↓")
                        .font(.system(size: 8, weight: .bold))
                        .foregroundStyle(.cyan.opacity(0.95))
                    Text(MonitorFormatters.speed(node.downloadBytesPerSec))
                        .font(.system(size: 8.2, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(Color.primary.opacity(0.86))
                }
                Spacer(minLength: 0)
            }
            .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4.5)
        .modifier(LiquidGlassCardModifier(cornerRadius: 12, isMuted: isOffline))
    }
}

// MARK: - Optional Bottom Quota Footer

public struct QuotaFooterView: View {
    public let quota: QuotaSummary
    public let compact: Bool

    public init(quota: QuotaSummary, compact: Bool) {
        self.quota = quota
        self.compact = compact
    }

    private var barColor: Color { MetricColors.quota(quota) }

    public var body: some View {
        VStack(alignment: .leading, spacing: compact ? 3 : 4) {
            HStack(spacing: 4) {
                Image(systemName: quota.isWarning || quota.isCritical ? "exclamationmark.triangle.fill" : "network")
                    .font(.system(size: compact ? 8.5 : 9.5, weight: .semibold))
                    .foregroundStyle(barColor)

                Text(compact ? quota.shortLabel : quota.label)
                    .font(.system(size: compact ? 9 : 10, weight: .medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                Text(quota.summaryText)
                    .font(.system(size: compact ? 9 : 10, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(quota.isWarning || quota.isCritical ? barColor : Color.primary.opacity(0.9))
                    .lineLimit(1)
            }

            ThinMetricBar(progress: quota.progress, tint: barColor, height: compact ? 4 : 5)
        }
    }
}
