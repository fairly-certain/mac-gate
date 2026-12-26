import AppKit
import MacGateCore
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        GateAppModel.shared.start()
    }

    func applicationWillTerminate(_ notification: Notification) {
        GateAppModel.shared.stop()
    }
}

@main
struct MacGateApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @ObservedObject private var model = GateAppModel.shared

    var body: some Scene {
        MenuBarExtra {
            GatePanelView(model: model)
        } label: {
            Image(systemName: menuBarSymbolName)
                .accessibilityLabel(menuBarAccessibilityLabel)
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarSymbolName: String {
        if model.isPaused {
            return "pause.circle"
        }
        if model.activeCameraStreams > 0 {
            return "video.fill"
        }
        return "lock.shield"
    }

    private var menuBarAccessibilityLabel: String {
        if model.isPaused {
            return "MacGate (Paused)"
        }
        if model.activeCameraStreams > 0 {
            return "MacGate (Camera active)"
        }
        return "MacGate"
    }
}

private enum TokenScopePreset: String, CaseIterable, Identifiable {
    case cameraAndScreen = "Camera + Screen"
    case visionAndAudio = "Vision + Audio"
    case axReadOnly = "AX Read-Only"
    case fullAccess = "Full Access"

    var id: String { rawValue }

    var scopes: [String] {
        switch self {
        case .cameraAndScreen: return ["camera", "screen"]
        case .visionAndAudio: return ["camera", "screen", "audio"]
        case .axReadOnly: return ["ax:read"]
        case .fullAccess: return ["*"]
        }
    }
}

private struct GatePanelView: View {
    @ObservedObject var model: GateAppModel
    @State private var newTokenName: String = ""
    @State private var selectedPreset: TokenScopePreset = .cameraAndScreen

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection

            if let lastError = model.lastError {
                Text(lastError)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }

            Divider()
            permissionsSection

            Divider()
            runtimeSection

            Divider()
            scopedTokensSection

            Divider()
            recentRequestsSection

            Divider()
            footerSection
        }
        .padding(14)
        .frame(width: 380)
        .onAppear {
            model.refreshPermissions()
        }
    }

    private var headerSection: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text("MacGate")
                    .font(.headline)
                Text(statusText)
                    .font(.caption)
                    .foregroundStyle(statusColor)
            }

            Spacer()

            Button(model.isPaused ? "Resume" : "Pause") {
                model.togglePause()
            }
            .controlSize(.small)

            Button {
                model.refreshPermissions()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .controlSize(.small)
            .help("Refresh permissions and stream counts")
        }
    }

    private var permissionsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Permissions")
                .font(.subheadline.weight(.semibold))

            PermissionRow(
                title: "Camera",
                status: model.permissions.camera,
                onGrant: { model.requestCamera() },
                onOpenSettings: { model.openSystemSettings(.camera) }
            )
            PermissionRow(
                title: "Microphone",
                status: model.permissions.microphone,
                onGrant: { model.requestMicrophone() },
                onOpenSettings: { model.openSystemSettings(.microphone) }
            )
            PermissionRow(
                title: "Screen Recording",
                status: model.permissions.screenRecording,
                onGrant: { model.requestScreen() },
                onOpenSettings: { model.openSystemSettings(.screenRecording) }
            )
            PermissionRow(
                title: "Accessibility",
                status: model.permissions.accessibility,
                onGrant: { model.requestAccessibility() },
                onOpenSettings: { model.openSystemSettings(.accessibility) }
            )
            PermissionRow(
                title: "Full Disk Access",
                status: model.permissions.fullDiskAccess,
                onGrant: nil,
                onOpenSettings: { model.openSystemSettings(.fullDiskAccess) }
            )
        }
    }

    private var runtimeSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Runtime")
                .font(.subheadline.weight(.semibold))

            Text(model.socketPath)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)

            HStack(spacing: 8) {
                Button("Copy Socket") {
                    model.copySocketPath()
                }
                .controlSize(.small)

                Button("Copy Token") {
                    model.copyToken()
                }
                .controlSize(.small)

                Spacer()

                Text("Cam \(model.activeCameraStreams)  Scr \(model.activeScreenStreams)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if model.httpBridgeRunning {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text("HTTP")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Text("127.0.0.1:\(String(model.httpPort))")
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        Spacer()
                    }

                    if let tailscaleURL = model.tailscaleURL {
                        HStack(spacing: 6) {
                            Text(tailscaleURL)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)

                            Spacer(minLength: 4)

                            Button("Copy URL") {
                                model.copyTailscaleURL()
                            }
                            .controlSize(.mini)
                        }
                    }
                }
            }

            HStack(spacing: 8) {
                Toggle(
                    "Start at Login",
                    isOn: Binding(
                        get: { model.loginItemState == .enabled },
                        set: { _ in model.toggleLoginItem() }
                    )
                )
                .toggleStyle(.checkbox)
                .font(.callout)
                .disabled(model.loginItemState == .unavailable)

                Spacer()

                if model.loginItemState == .requiresApproval {
                    Text("Requires approval in Login Items")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                } else if model.loginItemState == .unavailable {
                    Text("App bundle required")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var activeTokens: [ScopedTokenInfo] {
        model.tokens.filter { !$0.revoked }
    }

    private var scopedTokensSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Scoped Tokens")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if !activeTokens.isEmpty {
                    Text("\(activeTokens.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if activeTokens.isEmpty {
                Text("No active scoped tokens")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(activeTokens) { info in
                            HStack(spacing: 6) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(info.name)
                                        .font(.caption.weight(.medium))
                                        .lineLimit(1)
                                    Text(info.scopes.joined(separator: ", "))
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                    if let summary = restrictionSummary(for: info) {
                                        Text(summary)
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(isExpiredOrExhausted(info) ? Color.orange : Color.secondary)
                                            .lineLimit(1)
                                            .truncationMode(.tail)
                                    }
                                }
                                Spacer(minLength: 4)
                                Button("Revoke") {
                                    model.revokeScopedToken(id: info.id)
                                }
                                .controlSize(.mini)
                            }
                            .padding(.vertical, 1)
                        }
                    }
                }
                .frame(maxHeight: 110)
            }

            HStack(spacing: 6) {
                TextField("Token name", text: $newTokenName)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)

                Picker("", selection: $selectedPreset) {
                    ForEach(TokenScopePreset.allCases) { preset in
                        Text(preset.rawValue).tag(preset)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 126)

                Button("Mint & Copy") {
                    if model.createScopedToken(
                        name: newTokenName,
                        scopes: selectedPreset.scopes
                    ) != nil {
                        newTokenName = ""
                    }
                }
                .controlSize(.small)
                .disabled(
                    !model.isRunning
                        || newTokenName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }

            if let banner = model.lastCreatedTokenBanner {
                Text(banner)
                    .font(.caption2)
                    .foregroundStyle(.green)
            }
        }
    }

    private var recentRequestsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Recent Requests")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if !model.logs.isEmpty {
                    Text("\(model.logs.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Button("Audit Log") {
                    model.revealAuditLog()
                }
                .controlSize(.mini)
            }

            if model.logs.isEmpty {
                Text("No requests yet")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(model.logs) { entry in
                            RequestLogRow(entry: entry)
                        }
                    }
                }
                .frame(maxHeight: 180)
            }
        }
    }

    private var footerSection: some View {
        HStack {
            if !model.isRunning {
                Button("Start Server") {
                    model.start()
                }
                .controlSize(.small)
            }
            Spacer()
            Button("Quit MacGate") {
                NSApplication.shared.terminate(nil)
            }
            .controlSize(.small)
        }
    }

    private func restrictionSummary(for info: ScopedTokenInfo) -> String? {
        var parts: [String] = []
        if let apps = info.allowedApps, !apps.isEmpty {
            parts.append("apps: \(apps.joined(separator: ","))")
        }
        if let paths = info.allowedPaths, !paths.isEmpty {
            parts.append("paths: \(paths.count)")
        }
        if let approval = info.requireApprovalScopes, !approval.isEmpty {
            parts.append("approval: \(approval.joined(separator: ","))")
        }
        if let maxUses = info.maxUses {
            parts.append("uses: \(info.usesCount)/\(maxUses)")
        }
        if let expiresAt = info.expiresAt {
            if expiresAt <= Date() {
                parts.append("expired")
            } else {
                let formatter = RelativeDateTimeFormatter()
                formatter.unitsStyle = .abbreviated
                parts.append("exp: \(formatter.localizedString(for: expiresAt, relativeTo: Date()))")
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private func isExpiredOrExhausted(_ info: ScopedTokenInfo) -> Bool {
        if let expiresAt = info.expiresAt, expiresAt <= Date() {
            return true
        }
        if let maxUses = info.maxUses, info.usesCount >= maxUses {
            return true
        }
        return false
    }

    private var statusText: String {
        if !model.isRunning {
            return "Stopped"
        }
        return model.isPaused ? "Paused" : "Listening"
    }

    private var statusColor: Color {
        if !model.isRunning {
            return .red
        }
        return model.isPaused ? .orange : .secondary
    }
}

private struct PermissionRow: View {
    let title: String
    let status: PermissionStatus
    let onGrant: (() -> Void)?
    let onOpenSettings: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Text(title)
                .font(.callout)

            Spacer()

            Text(statusLabel)
                .font(.caption)
                .foregroundStyle(statusColor)

            if status != .granted, let onGrant {
                Button("Grant", action: onGrant)
                    .controlSize(.mini)
            }

            Button("Settings", action: onOpenSettings)
                .controlSize(.mini)
        }
    }

    private var statusLabel: String {
        switch status {
        case .granted: return "Granted"
        case .denied, .notDetermined, .restricted, .unknown: return "Needs access"
        }
    }

    private var statusColor: Color {
        status == .granted ? .green : .secondary
    }
}

private struct RequestLogRow: View {
    let entry: RequestLogEntry

    private var authLabel: String {
        if let tokenName = entry.tokenName, !tokenName.isEmpty {
            return "token:\(tokenName)"
        }
        return entry.authMethod.rawValue
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(entry.ok ? "ok" : "err")
                .font(.system(.caption2, design: .monospaced).weight(.semibold))
                .foregroundStyle(entry.ok ? Color.green : Color.red)
                .frame(width: 24, alignment: .leading)

            VStack(alignment: .leading, spacing: 1) {
                Text(entry.op)
                    .font(.system(.caption, design: .monospaced))
                    .lineLimit(1)
                Text("\(entry.callerName) (\(entry.callerPID)) · \(authLabel)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            Text(String(format: "%.1f ms", entry.durationMs))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}
