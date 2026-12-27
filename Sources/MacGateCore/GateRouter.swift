import AppKit
import Foundation
import os

public enum SettingsPane: String, CaseIterable, Sendable {
    case camera
    case microphone
    case screenRecording
    case accessibility
    case fullDiskAccess

    public var urlString: String {
        switch self {
        case .camera:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"
        case .microphone:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone"
        case .screenRecording:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
        case .accessibility:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
        case .fullDiskAccess:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
        }
    }
}

/// Retains a shared-memory ring buffer alive across the lifetime of an active stream
/// even if `ShmRingBuffer` itself is not declared `Sendable`.
private final class RingLifetimeHolder: @unchecked Sendable {
    let ring: ShmRingBuffer

    init(_ ring: ShmRingBuffer) {
        self.ring = ring
    }
}

struct HTTPBridgeState: Sendable {
    var enabled: Bool
    var port: UInt16
    var tailscaleURL: String?
}

public enum HardCeilingPolicy {
    /// Operations that mutate pause state or local security configuration.
    /// Hard-blocked over every RPC transport (local socket, HTTP bridge, and MCP).
    public static let forbiddenControlOps: Set<String> = [
        "pause", "unpause", "resume",
        "gate.pause", "gate.unpause", "gate.resume",
        "config.set", "config.update", "config.write",
        "settings.set", "settings.update", "settings.write",
        "allow_all_local_users", "allow_file_write", "allowed_team_ids"
    ]

    /// Scopes that the remote/Tailscale HTTP bridge may never mint via `tokens.create`.
    public static let httpForbiddenTokenScopes: Set<String> = [
        "*", "automation", "files:write"
    ]

    /// Token-management operations that scoped `mgt_` tokens may never invoke.
    public static let scopedTokenForbiddenOps: Set<String> = [
        "tokens.create", "tokens.revoke", "tokens.update", "tokens.extend"
    ]

    public static func checkControlOpCeiling(_ op: String) -> GateError? {
        let normalized = op.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if forbiddenControlOps.contains(normalized)
            || normalized.hasPrefix("config.")
            || normalized.hasPrefix("settings.")
            || normalized.hasPrefix("pause.") {
            return GateError(
                code: "forbidden_by_ceiling",
                message: "Operation '\(op)' is blocked by hard ceiling; pause state and security config can only be changed locally in the MacGate UI or config.json"
            )
        }
        return nil
    }

    public static func checkScopedTokenAdminCeiling(op: String, caller: CallerIdentity) -> GateError? {
        let normalized = op.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isScopedToken = caller.tokenID != nil
            || (caller.authMethod == .token && caller.tokenName != nil && caller.tokenName != "root")
        if isScopedToken && scopedTokenForbiddenOps.contains(normalized) {
            return GateError(
                code: "forbidden_by_ceiling",
                message: "Scoped mgt_ tokens cannot create, revoke, update, or extend tokens"
            )
        }
        if normalized == "tokens.update" || normalized == "tokens.extend" {
            return GateError(
                code: "forbidden_by_ceiling",
                message: "Tokens cannot extend their own ttl_seconds or scopes over RPC"
            )
        }
        return nil
    }

    public static func checkHTTPTokenCreateScopes(_ scopes: [String]) -> GateError? {
        for raw in scopes {
            let scope = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if httpForbiddenTokenScopes.contains(scope) || scope.hasPrefix("automation:") {
                return GateError(
                    code: "forbidden_by_ceiling",
                    message: "HTTP bridge cannot mint tokens with forbidden scope '\(scope)' (wildcard '*', 'automation', and 'files:write' are local-only)"
                )
            }
        }
        return nil
    }
}

final class GateRouterCore: Sendable {
    let authenticator: PeerAuthenticator
    let cameraProvider: CameraProvider
    let audioProvider: AudioProvider
    let screenProvider: ScreenProvider
    let accessibilityProvider: AccessibilityProvider
    let automationProvider: AutomationProvider
    let filesProvider: FilesProvider
    let auditLogger: AuditLogger
    let approvalGate: ApprovalGate
    let pickerProvider: PickerProvider
    let loginItemManager: LoginItemManager
    let tailscaleHelper: TailscaleHelper
    let httpBridgeEnabled: Bool
    let httpBridgePort: UInt16?
    let httpBridgeStateLock: OSAllocatedUnfairLock<HTTPBridgeState>
    let pauseLock: OSAllocatedUnfairLock<Bool>
    let streamRegistry: ActiveStreamRegistry
    let onLog: @Sendable (RequestLogEntry) -> Void
    let onStreamCountChange: @Sendable () -> Void
    let onTokensChange: @Sendable () -> Void

    init(
        authenticator: PeerAuthenticator,
        cameraProvider: CameraProvider,
        audioProvider: AudioProvider,
        screenProvider: ScreenProvider,
        accessibilityProvider: AccessibilityProvider,
        automationProvider: AutomationProvider,
        filesProvider: FilesProvider,
        auditLogger: AuditLogger,
        approvalGate: ApprovalGate,
        pickerProvider: PickerProvider,
        loginItemManager: LoginItemManager,
        tailscaleHelper: TailscaleHelper,
        httpBridgeEnabled: Bool,
        httpBridgePort: UInt16?,
        httpBridgeStateLock: OSAllocatedUnfairLock<HTTPBridgeState>,
        pauseLock: OSAllocatedUnfairLock<Bool>,
        streamRegistry: ActiveStreamRegistry = ActiveStreamRegistry(),
        onLog: @escaping @Sendable (RequestLogEntry) -> Void,
        onStreamCountChange: @escaping @Sendable () -> Void,
        onTokensChange: @escaping @Sendable () -> Void
    ) {
        self.authenticator = authenticator
        self.cameraProvider = cameraProvider
        self.audioProvider = audioProvider
        self.screenProvider = screenProvider
        self.accessibilityProvider = accessibilityProvider
        self.automationProvider = automationProvider
        self.filesProvider = filesProvider
        self.auditLogger = auditLogger
        self.approvalGate = approvalGate
        self.pickerProvider = pickerProvider
        self.loginItemManager = loginItemManager
        self.tailscaleHelper = tailscaleHelper
        self.httpBridgeEnabled = httpBridgeEnabled
        self.httpBridgePort = httpBridgePort
        self.httpBridgeStateLock = httpBridgeStateLock
        self.pauseLock = pauseLock
        self.streamRegistry = streamRegistry
        self.onLog = onLog
        self.onStreamCountChange = onStreamCountChange
        self.onTokensChange = onTokensChange
    }

    func snapshotPermissions() -> PermissionSnapshot {
        PermissionSnapshot(
            camera: cameraProvider.permissionStatus(),
            microphone: audioProvider.micPermissionStatus(),
            screenRecording: screenProvider.permissionStatus(),
            accessibility: accessibilityProvider.permissionStatus(),
            fullDiskAccess: filesProvider.fullDiskAccessStatus()
        )
    }

    func handle(
        request: GateRequest,
        caller: CallerIdentity,
        writer: StreamEventWriter
    ) async throws -> RouteResult {
        let startNs = MonotonicClock.uptimeNanoseconds()
        let isPaused = pauseLock.withLock { $0 }
        let params = request.params ?? [:]
        let requiredScope = ScopePolicy.requiredScope(for: request.op, params: params)
        let targetSummary = Self.redactedTarget(op: request.op, params: params)

        func elapsedMs() -> Double {
            let now = MonotonicClock.uptimeNanoseconds()
            return Double(now >= startNs ? now - startNs : 0) / 1_000_000.0
        }

        let redactedArgv = caller.commandLineArgs.map { PeerAuthenticator.redactCommandLineArgs($0) }

        func emitLogAndAudit(
            ok: Bool,
            detail: String,
            errorCode: String?,
            authMethod: AuthMethod,
            tokenName: String?,
            signingID: String?
        ) {
            let durationMs = elapsedMs()
            let entry = RequestLogEntry(
                op: request.op,
                callerName: caller.processName,
                callerPID: caller.pid,
                authMethod: authMethod,
                tokenName: tokenName,
                ok: ok,
                detail: detail,
                durationMs: durationMs
            )
            onLog(entry)
            auditLogger.append(AuditReceipt(
                op: request.op,
                callerProcess: caller.processName,
                callerPID: caller.pid,
                authMethod: authMethod,
                tokenName: tokenName,
                signingID: signingID,
                scope: requiredScope,
                target: targetSummary,
                ok: ok,
                errorCode: errorCode,
                durationMs: durationMs,
                parentPath: caller.parentPath,
                teamID: caller.teamID,
                signatureValid: caller.signatureValid,
                argv: redactedArgv
            ))
        }

        let shouldConsume = (request.op != "status" && request.op != "stream.stop")
        let authOutcome = authenticator.authorizeDetailed(
            caller: caller,
            providedToken: request.token,
            consumeUse: shouldConsume && !isPaused && HardCeilingPolicy.checkControlOpCeiling(request.op) == nil
        )
        let effectiveCaller = authOutcome.caller
        if effectiveCaller.authMethod == .denied {
            let err = GateError(
                code: authOutcome.denialCode ?? "unauthorized",
                message: authOutcome.denialReason ?? "Caller is not authorized"
            )
            emitLogAndAudit(
                ok: false,
                detail: err.code,
                errorCode: err.code,
                authMethod: .denied,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw err
        }

        // Hard ceiling: block pause/unpause/config mutations over every RPC transport (even while paused).
        if let ceilingErr = HardCeilingPolicy.checkControlOpCeiling(request.op) {
            emitLogAndAudit(
                ok: false,
                detail: ceilingErr.code,
                errorCode: ceilingErr.code,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw ceilingErr
        }

        if isPaused {
            let err = GateError(code: "paused", message: "MacGate is paused")
            emitLogAndAudit(
                ok: false,
                detail: err.code,
                errorCode: err.code,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw err
        }

        if shouldConsume, effectiveCaller.tokenMaxUses != nil {
            onTokensChange()
        }

        // Hard ceiling: scoped mgt_ tokens can never mint, revoke, update, or extend tokens.
        if let tokenCeilingErr = HardCeilingPolicy.checkScopedTokenAdminCeiling(op: request.op, caller: effectiveCaller) {
            emitLogAndAudit(
                ok: false,
                detail: tokenCeilingErr.code,
                errorCode: tokenCeilingErr.code,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw tokenCeilingErr
        }

        // Hard ceiling: remote HTTP bridge cannot mint tokens with wildcard, automation, or files:write scopes.
        if effectiveCaller.transport == "http",
           request.op == "tokens.create",
           let rawScopes = params["scopes"]?.arrayValue {
            let requestedScopes = rawScopes.compactMap(\.stringValue)
            if let httpCeilingErr = HardCeilingPolicy.checkHTTPTokenCreateScopes(requestedScopes) {
                emitLogAndAudit(
                    ok: false,
                    detail: httpCeilingErr.code,
                    errorCode: httpCeilingErr.code,
                    authMethod: effectiveCaller.authMethod,
                    tokenName: effectiveCaller.tokenName,
                    signingID: effectiveCaller.signingID
                )
                throw httpCeilingErr
            }
        }

        if !ScopePolicy.allows(grantedScopes: effectiveCaller.grantedScopes, required: requiredScope) {
            let err = GateError(code: "scope_denied", message: "Token lacks required scope '\(requiredScope)'")
            emitLogAndAudit(
                ok: false,
                detail: err.code,
                errorCode: err.code,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw err
        }

        let requiresApproval: Bool
        if requiredScope != "status",
           let approvalScopes = effectiveCaller.requireApprovalScopes,
           !approvalScopes.isEmpty,
           ScopePolicy.allows(grantedScopes: approvalScopes, required: requiredScope) {
            requiresApproval = true
        } else {
            requiresApproval = false
        }

        if let preCheckError = await preApprovalPolicyError(
            op: request.op,
            params: params,
            caller: effectiveCaller,
            requiresApproval: requiresApproval
        ) {
            emitLogAndAudit(
                ok: false,
                detail: preCheckError.code,
                errorCode: preCheckError.code,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw preCheckError
        }

        if requiresApproval {
            do {
                try await approvalGate.requestApproval(
                    callerLabel: effectiveCaller.tokenName ?? effectiveCaller.processName,
                    op: request.op,
                    targetSummary: targetSummary,
                    callerLineage: ApprovalGate.formatCallerLineage(effectiveCaller)
                )
            } catch let error as GateError {
                emitLogAndAudit(
                    ok: false,
                    detail: error.code,
                    errorCode: error.code,
                    authMethod: effectiveCaller.authMethod,
                    tokenName: effectiveCaller.tokenName,
                    signingID: effectiveCaller.signingID
                )
                throw error
            } catch {
                let err = GateError(code: "approval_denied", message: error.localizedDescription)
                emitLogAndAudit(
                    ok: false,
                    detail: err.code,
                    errorCode: err.code,
                    authMethod: effectiveCaller.authMethod,
                    tokenName: effectiveCaller.tokenName,
                    signingID: effectiveCaller.signingID
                )
                throw err
            }
        }

        do {
            let routeResult = try await dispatch(
                op: request.op,
                params: params,
                caller: effectiveCaller,
                isPaused: isPaused,
                writer: writer
            )
            let detail = routeResult.fdToTransfer != nil
                ? "fd"
                : (routeResult.binaryPayload.map { "\($0.count) B" } ?? "ok")
            emitLogAndAudit(
                ok: true,
                detail: detail,
                errorCode: nil,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            return routeResult
        } catch let error as GateError {
            emitLogAndAudit(
                ok: false,
                detail: error.code,
                errorCode: error.code,
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw error
        } catch {
            emitLogAndAudit(
                ok: false,
                detail: "internal_error",
                errorCode: "internal_error",
                authMethod: effectiveCaller.authMethod,
                tokenName: effectiveCaller.tokenName,
                signingID: effectiveCaller.signingID
            )
            throw GateError(code: "internal_error", message: error.localizedDescription)
        }
    }

    private func preApprovalPolicyError(
        op: String,
        params: [String: JSONValue],
        caller: CallerIdentity,
        requiresApproval: Bool
    ) async -> GateError? {
        switch op {
        case "automation.run":
            if caller.allowedApps != nil {
                return GateError(
                    code: "scope_denied",
                    message: "automation.run is blocked on tokens with allowed_apps because AppleScript can invoke shell commands or other applications"
                )
            }
            if params["script"]?.stringValue == nil {
                return GateError(code: "invalid_params", message: "Missing required param 'script'")
            }

        case "screen.stream.start":
            if caller.allowedApps != nil {
                return GateError(
                    code: "scope_denied",
                    message: "Full-display screen.stream.start is blocked when token restricts allowed_apps"
                )
            }
            if let rawWindowID = params["window_id"], rawWindowID != .null {
                return GateError(
                    code: "invalid_params",
                    message: "screen.stream.start does not support 'window_id'; only full-display streaming is supported"
                )
            }
            let displayID: UInt32?
            do {
                displayID = try parseOptionalUInt32(params: params, key: "display_id")
            } catch let error as GateError {
                return error
            } catch {
                return GateError(code: "invalid_params", message: error.localizedDescription)
            }
            if let did = displayID, requiresApproval {
                do {
                    guard try await screenProvider.displayExists(displayID: did) else {
                        return GateError(code: "not_found", message: "Display \(did) not found")
                    }
                } catch let error as GateError {
                    return error
                } catch {
                    return GateError(code: "capture_failed", message: error.localizedDescription)
                }
            }

        case "screen.snap":
            let displayID: UInt32?
            let windowID: UInt32?
            do {
                displayID = try parseOptionalUInt32(params: params, key: "display_id")
                windowID = try parseOptionalUInt32(params: params, key: "window_id")
            } catch let error as GateError {
                return error
            } catch {
                return GateError(code: "invalid_params", message: error.localizedDescription)
            }
            if let rawFormat = params["format"], rawFormat != .null, rawFormat.stringValue == nil {
                return GateError(code: "invalid_params", message: "Param 'format' must be a string")
            }
            let format = (params["format"]?.stringValue ?? "png").lowercased()
            guard format == "png" || format == "jpeg" else {
                return GateError(
                    code: "invalid_params",
                    message: "Unsupported screen.snap format '\(format)'; expected 'png' or 'jpeg'"
                )
            }
            if caller.allowedApps != nil, windowID == nil {
                return GateError(
                    code: "scope_denied",
                    message: "Full-display screen.snap is blocked when token restricts allowed_apps; specify window_id"
                )
            }
            if let wid = windowID {
                if caller.allowedApps != nil || requiresApproval {
                    do {
                        guard let owner = try await screenProvider.windowOwner(windowID: wid) else {
                            return GateError(code: "not_found", message: "Window \(wid) not found")
                        }
                        if let allowedApps = caller.allowedApps,
                           !ScopePolicy.allowsApp(
                               allowedApps: allowedApps,
                               appName: owner.appName,
                               bundleID: owner.bundleID
                           ) {
                            return GateError(
                                code: "scope_denied",
                                message: "Window owner is outside this token's allowed_apps"
                            )
                        }
                    } catch let error as GateError {
                        return error
                    } catch {
                        return GateError(code: "capture_failed", message: error.localizedDescription)
                    }
                }
            } else if let did = displayID, requiresApproval {
                do {
                    guard try await screenProvider.displayExists(displayID: did) else {
                        return GateError(code: "not_found", message: "Display \(did) not found")
                    }
                } catch let error as GateError {
                    return error
                } catch {
                    return GateError(code: "capture_failed", message: error.localizedDescription)
                }
            }

        case "ax.focused":
            if let allowedApps = caller.allowedApps {
                let front = accessibilityProvider.frontmostAppInfo()
                if front == nil || !ScopePolicy.allowsApp(
                    allowedApps: allowedApps,
                    appName: front?.appName,
                    bundleID: front?.bundleID
                ) {
                    return GateError(
                        code: "scope_denied",
                        message: "Frontmost app is outside this token's allowed_apps"
                    )
                }
            }

        case "ax.type":
            if params["text"]?.stringValue == nil {
                return GateError(code: "invalid_params", message: "Missing required param 'text'")
            }
            if let allowedApps = caller.allowedApps {
                let front = accessibilityProvider.frontmostAppInfo()
                if front == nil || !ScopePolicy.allowsApp(
                    allowedApps: allowedApps,
                    appName: front?.appName,
                    bundleID: front?.bundleID
                ) {
                    return GateError(
                        code: "scope_denied",
                        message: "Frontmost app is outside this token's allowed_apps"
                    )
                }
            }

        case "ax.hotkey":
            if params["key"]?.stringValue == nil {
                return GateError(code: "invalid_params", message: "Missing required param 'key'")
            }
            if let allowedApps = caller.allowedApps {
                let front = accessibilityProvider.frontmostAppInfo()
                if front == nil || !ScopePolicy.allowsApp(
                    allowedApps: allowedApps,
                    appName: front?.appName,
                    bundleID: front?.bundleID
                ) {
                    return GateError(
                        code: "scope_denied",
                        message: "Frontmost app is outside this token's allowed_apps"
                    )
                }
            }

        case "ax.click":
            guard let x = params["x"]?.doubleValue, let y = params["y"]?.doubleValue,
                  x.isFinite, y.isFinite else {
                return GateError(code: "invalid_params", message: "Missing required numeric params 'x' and 'y'")
            }
            if let allowedApps = caller.allowedApps {
                let atPoint = accessibilityProvider.appInfo(atPoint: x, y: y)
                if atPoint == nil || !ScopePolicy.allowsApp(
                    allowedApps: allowedApps,
                    appName: atPoint?.appName,
                    bundleID: atPoint?.bundleID
                ) {
                    return GateError(
                        code: "scope_denied",
                        message: "Target at (\(x), \(y)) is outside this token's allowed_apps"
                    )
                }
            }

        case "ax.action":
            guard let action = params["action"]?.stringValue else {
                return GateError(code: "invalid_params", message: "Missing required param 'action'")
            }
            let normalizedAction = action.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard normalizedAction == "raise" || normalizedAction == "press" else {
                return GateError(
                    code: "invalid_params",
                    message: "Unsupported ax.action '\(action)'; expected 'raise' or 'press'"
                )
            }
            let explicitPID: Int32?
            do {
                explicitPID = try parseOptionalPositiveInt32(params: params, key: "pid")
            } catch let error as GateError {
                return error
            } catch {
                return GateError(code: "invalid_params", message: error.localizedDescription)
            }
            if let allowedApps = caller.allowedApps {
                let targetApp: AppTargetInfo?
                if let explicitPID {
                    targetApp = accessibilityProvider.appInfo(forPID: explicitPID)
                } else {
                    targetApp = accessibilityProvider.frontmostAppInfo()
                }
                if targetApp == nil || !ScopePolicy.allowsApp(
                    allowedApps: allowedApps,
                    appName: targetApp?.appName,
                    bundleID: targetApp?.bundleID
                ) {
                    return GateError(
                        code: "scope_denied",
                        message: "Target app is outside this token's allowed_apps"
                    )
                }
            }

        case "files.open", "files.read", "files.list":
            guard let path = params["path"]?.stringValue else {
                return GateError(code: "invalid_params", message: "Missing required param 'path'")
            }
            if let allowedPaths = caller.allowedPaths,
               !ScopePolicy.allowsPath(allowedPaths: allowedPaths, targetPath: path) {
                return GateError(
                    code: "scope_denied",
                    message: "Path is outside this token's allowed_paths"
                )
            }

        default:
            break
        }

        return nil
    }

    private func dispatch(
        op: String,
        params: [String: JSONValue],
        caller: CallerIdentity,
        isPaused: Bool,
        writer: StreamEventWriter
    ) async throws -> RouteResult {
        switch op {
        case "status":
            let permissions = snapshotPermissions()
            let bridgeState = httpBridgeStateLock.withLock { $0 }
            let auditHealth = auditLogger.healthSnapshot()
            return RouteResult(result: .object([
                "version": .string(MacGateBuildInfo.version),
                "pid": .int(Int64(ProcessInfo.processInfo.processIdentifier)),
                "host_name": .string(tailscaleHelper.localHostName()),
                "paused": .bool(isPaused),
                "login_item": .string(loginItemManager.status().rawValue),
                "http_bridge": .object([
                    "enabled": .bool(bridgeState.enabled),
                    "port": .int(Int64(bridgeState.port)),
                    "tailscale_url": bridgeState.tailscaleURL.map(JSONValue.string) ?? .null
                ]),
                "audit": .object([
                    "path": .string(auditLogger.path),
                    "dropped_count": .int(Int64(auditHealth.droppedCount)),
                    "last_error": auditHealth.lastError.map(JSONValue.string) ?? .null
                ]),
                "active_streams": .object([
                    "camera": .int(Int64(cameraProvider.activeStreamCount)),
                    "screen": .int(Int64(screenProvider.activeStreamCount))
                ]),
                "caller": encodeToJSONValue(caller),
                "permissions": encodeToJSONValue(permissions)
            ]))

        case "camera.list":
            return RouteResult(result: cameraProvider.listDevices())

        case "camera.snap":
            let deviceID = params["device_id"]?.stringValue
            let quality = clampQuality(params["quality"]?.doubleValue ?? 0.85)
            let snap = try await cameraProvider.captureSnapshot(
                deviceID: deviceID,
                quality: quality
            )
            return RouteResult(
                result: .object([
                    "width": .int(Int64(snap.width)),
                    "height": .int(Int64(snap.height)),
                    "format": .string("jpeg"),
                    "capture_ms": .double(snap.captureMs),
                    "device_name": .string(snap.deviceName)
                ]),
                binaryPayload: snap.jpeg
            )

        case "camera.stream.start":
            let deviceID = params["device_id"]?.stringValue
            let width = params["width"]?.intValue
            let height = params["height"]?.intValue
            let fps = params["fps"]?.intValue
            let started = try await cameraProvider.startStream(
                deviceID: deviceID,
                width: width,
                height: height,
                fps: fps,
                writer: writer
            )
            let holder = RingLifetimeHolder(started.ring)
            let streamID = started.stream.streamID
            let originalStop = started.stream.stop
            let notifyStreamChange = onStreamCountChange
            let registry = self.streamRegistry
            let ownerHash = authenticator.tokenStore.tokenHash(forID: caller.tokenID)
            registry.register(
                streamID: streamID,
                kind: "camera",
                tokenID: caller.tokenID,
                tokenHash: ownerHash,
                tokenName: caller.tokenName
            ) { reason in
                // Seal synchronously so zero further frames enter shared memory.
                holder.ring.seal()
                // Run socket abort/write and capture teardown asynchronously so Pause never blocks @MainActor.
                DispatchQueue.global(qos: .userInitiated).async {
                    if reason == "token_revoked" || reason == "paused" {
                        writer.abort(withEvent: [
                            "event": .string("stream_stopped"),
                            "stream_id": .string(streamID),
                            "reason": .string(reason)
                        ])
                    }
                    originalStop()
                    withExtendedLifetime(holder) {}
                    notifyStreamChange()
                }
            }
            let wrappedStream = StreamAttachment(streamID: streamID) {
                _ = registry.abort(streamID: streamID, reason: "stopped")
            }
            onStreamCountChange()
            return RouteResult(
                result: started.metadata,
                fdToTransfer: holder.ring.fd,
                closeFDAfterSend: false,
                stream: wrappedStream
            )

        case "screen.displays":
            let displays = try await screenProvider.listDisplays(allowedApps: caller.allowedApps)
            return RouteResult(result: displays)

        case "screen.snap":
            let displayID = try parseOptionalUInt32(params: params, key: "display_id")
            let windowID = try parseOptionalUInt32(params: params, key: "window_id")
            let format = (params["format"]?.stringValue ?? "png").lowercased()
            guard format == "png" || format == "jpeg" else {
                throw GateError(
                    code: "invalid_params",
                    message: "Unsupported screen.snap format '\(format)'; expected 'png' or 'jpeg'"
                )
            }
            if let allowedApps = caller.allowedApps {
                guard let wid = windowID else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Full-display screen.snap is blocked when token restricts allowed_apps; specify window_id"
                    )
                }
                guard let owner = try await screenProvider.windowOwner(windowID: wid) else {
                    throw GateError(code: "not_found", message: "Window \(wid) not found")
                }
                guard ScopePolicy.allowsApp(
                    allowedApps: allowedApps,
                    appName: owner.appName,
                    bundleID: owner.bundleID
                ) else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Window owner is outside this token's allowed_apps"
                    )
                }
            }
            let quality = clampQuality(params["quality"]?.doubleValue ?? 0.85)
            let snap = try await screenProvider.captureSnapshot(
                displayID: displayID,
                windowID: windowID,
                format: format,
                quality: quality
            )
            return RouteResult(
                result: .object([
                    "width": .int(Int64(snap.width)),
                    "height": .int(Int64(snap.height)),
                    "format": .string(snap.format),
                    "capture_ms": .double(snap.captureMs)
                ]),
                binaryPayload: snap.data
            )

        case "screen.stream.start":
            if caller.allowedApps != nil {
                throw GateError(
                    code: "scope_denied",
                    message: "Full-display screen.stream.start is blocked when token restricts allowed_apps"
                )
            }
            if let rawWindowID = params["window_id"], rawWindowID != .null {
                throw GateError(
                    code: "invalid_params",
                    message: "screen.stream.start does not support 'window_id'; only full-display streaming is supported"
                )
            }
            let displayID = try parseOptionalUInt32(params: params, key: "display_id")
            let width = params["width"]?.intValue
            let height = params["height"]?.intValue
            let fps = params["fps"]?.intValue
            let started = try await screenProvider.startStream(
                displayID: displayID,
                width: width,
                height: height,
                fps: fps,
                writer: writer
            )
            let holder = RingLifetimeHolder(started.ring)
            let streamID = started.stream.streamID
            let originalStop = started.stream.stop
            let notifyStreamChange = onStreamCountChange
            let registry = self.streamRegistry
            let ownerHash = authenticator.tokenStore.tokenHash(forID: caller.tokenID)
            registry.register(
                streamID: streamID,
                kind: "screen",
                tokenID: caller.tokenID,
                tokenHash: ownerHash,
                tokenName: caller.tokenName
            ) { reason in
                // Seal synchronously so zero further frames enter shared memory.
                holder.ring.seal()
                // Run socket abort/write and capture teardown asynchronously so Pause never blocks @MainActor.
                DispatchQueue.global(qos: .userInitiated).async {
                    if reason == "token_revoked" || reason == "paused" {
                        writer.abort(withEvent: [
                            "event": .string("stream_stopped"),
                            "stream_id": .string(streamID),
                            "reason": .string(reason)
                        ])
                    }
                    originalStop()
                    withExtendedLifetime(holder) {}
                    notifyStreamChange()
                }
            }
            let wrappedStream = StreamAttachment(streamID: streamID) {
                _ = registry.abort(streamID: streamID, reason: "stopped")
            }
            onStreamCountChange()
            return RouteResult(
                result: started.metadata,
                fdToTransfer: holder.ring.fd,
                closeFDAfterSend: false,
                stream: wrappedStream
            )

        case "stream.stop":
            return RouteResult(result: .object(["stopped": .bool(true)]))

        case "audio.devices":
            return RouteResult(result: audioProvider.listDevices())

        case "audio.record":
            let source = params["source"]?.stringValue ?? "mic"
            let seconds = params["seconds"]?.doubleValue ?? 3.0
            let sampleRate = params["sample_rate"]?.intValue
            let audioStreamID = UUID().uuidString.lowercased()
            let registry = self.streamRegistry
            let ownerHash = authenticator.tokenStore.tokenHash(forID: caller.tokenID)
            defer {
                registry.unregister(streamID: audioStreamID)
            }
            let res = try await audioProvider.record(
                source: source,
                seconds: seconds,
                sampleRate: sampleRate
            ) { cancelRecording in
                registry.register(
                    streamID: audioStreamID,
                    kind: "audio",
                    tokenID: caller.tokenID,
                    tokenHash: ownerHash,
                    tokenName: caller.tokenName
                ) { reason in
                    // Do not abort the socket directly: audio.record has not sent an initial response
                    // yet, so cancelling lets it return a normal structured JSON error envelope.
                    cancelRecording(reason)
                }
            }
            return RouteResult(result: res.metadata, binaryPayload: res.wav)

        case "ax.focused":
            if let allowedApps = caller.allowedApps {
                guard let front = accessibilityProvider.frontmostAppInfo(),
                      ScopePolicy.allowsApp(
                          allowedApps: allowedApps,
                          appName: front.appName,
                          bundleID: front.bundleID
                      ) else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Frontmost app is outside this token's allowed_apps"
                    )
                }
            }
            let maxDepth = params["max_depth"]?.intValue ?? 4
            let maxNodes = params["max_nodes"]?.intValue ?? 80
            let info = try accessibilityProvider.focusedInfo(
                maxDepth: maxDepth,
                maxNodes: maxNodes
            )
            return RouteResult(result: info)

        case "ax.windows":
            let maxApps = params["max_apps"]?.intValue ?? 20
            let windows = try accessibilityProvider.listWindows(
                maxApps: maxApps,
                allowedApps: caller.allowedApps
            )
            return RouteResult(result: windows)

        case "ax.action":
            guard let action = params["action"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'action'")
            }
            let pid = try parseOptionalPositiveInt32(params: params, key: "pid")
            if let allowedApps = caller.allowedApps {
                let targetApp: AppTargetInfo?
                if let pid {
                    targetApp = accessibilityProvider.appInfo(forPID: pid)
                } else {
                    targetApp = accessibilityProvider.frontmostAppInfo()
                }
                guard let targetApp,
                      ScopePolicy.allowsApp(
                          allowedApps: allowedApps,
                          appName: targetApp.appName,
                          bundleID: targetApp.bundleID
                      ) else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Target app is outside this token's allowed_apps"
                    )
                }
            }
            let windowTitle = params["window_title"]?.stringValue
            let role = params["role"]?.stringValue
            let title = params["title"]?.stringValue
            let res = try accessibilityProvider.performAction(
                action: action,
                pid: pid,
                windowTitle: windowTitle,
                role: role,
                title: title
            )
            return RouteResult(result: res)

        case "ax.click":
            guard let x = params["x"]?.doubleValue, let y = params["y"]?.doubleValue else {
                throw GateError(code: "invalid_params", message: "Missing required numeric params 'x' and 'y'")
            }
            if let allowedApps = caller.allowedApps {
                guard let atPoint = accessibilityProvider.appInfo(atPoint: x, y: y),
                      ScopePolicy.allowsApp(
                          allowedApps: allowedApps,
                          appName: atPoint.appName,
                          bundleID: atPoint.bundleID
                      ) else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Target at (\(x), \(y)) is outside this token's allowed_apps"
                    )
                }
            }
            let button = params["button"]?.stringValue ?? "left"
            let clicks = params["clicks"]?.intValue ?? 1
            let res = try accessibilityProvider.click(x: x, y: y, button: button, clicks: clicks)
            return RouteResult(result: res)

        case "ax.type":
            guard let text = params["text"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'text'")
            }
            if let allowedApps = caller.allowedApps {
                guard let front = accessibilityProvider.frontmostAppInfo(),
                      ScopePolicy.allowsApp(
                          allowedApps: allowedApps,
                          appName: front.appName,
                          bundleID: front.bundleID
                      ) else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Frontmost app is outside this token's allowed_apps"
                    )
                }
            }
            let delayMs = params["delay_ms"]?.intValue ?? 4
            let res = try accessibilityProvider.typeText(text: text, delayMs: delayMs)
            return RouteResult(result: res)

        case "ax.hotkey":
            guard let key = params["key"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'key'")
            }
            if let allowedApps = caller.allowedApps {
                guard let front = accessibilityProvider.frontmostAppInfo(),
                      ScopePolicy.allowsApp(
                          allowedApps: allowedApps,
                          appName: front.appName,
                          bundleID: front.bundleID
                      ) else {
                    throw GateError(
                        code: "scope_denied",
                        message: "Frontmost app is outside this token's allowed_apps"
                    )
                }
            }
            let modifiers = params["modifiers"]?.arrayValue?.compactMap(\.stringValue) ?? []
            let res = try accessibilityProvider.hotkey(key: key, modifiers: modifiers)
            return RouteResult(result: res)

        case "automation.run":
            if caller.allowedApps != nil {
                throw GateError(
                    code: "scope_denied",
                    message: "automation.run is blocked on tokens with allowed_apps because AppleScript can invoke shell commands or other applications"
                )
            }
            guard let script = params["script"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'script'")
            }
            let targetApp = params["target_app"]?.stringValue
            let timeoutS = params["timeout_s"]?.doubleValue ?? 10.0
            let res = try await automationProvider.runAppleScript(
                script: script,
                targetApp: targetApp,
                timeoutSeconds: timeoutS
            )
            return RouteResult(result: res)

        case "files.open":
            guard let path = params["path"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'path'")
            }
            guard ScopePolicy.allowsPath(allowedPaths: caller.allowedPaths, targetPath: path) else {
                throw GateError(code: "scope_denied", message: "Path is outside this token's allowed_paths")
            }
            let mode = params["mode"]?.stringValue ?? "r"
            let opened = try filesProvider.openFile(
                path: path,
                mode: mode,
                allowWrite: authenticator.config.allowFileWrite
            )
            return RouteResult(
                result: opened.metadata,
                fdToTransfer: opened.fd,
                closeFDAfterSend: true
            )

        case "files.read":
            guard let path = params["path"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'path'")
            }
            guard ScopePolicy.allowsPath(allowedPaths: caller.allowedPaths, targetPath: path) else {
                throw GateError(code: "scope_denied", message: "Path is outside this token's allowed_paths")
            }
            let offset: Int64
            switch params["offset"] {
            case nil, .null:
                offset = 0
            case .int(let i):
                offset = i
            case .double(let d):
                guard d.isFinite, let exact = Int64(exactly: d) else {
                    throw GateError(code: "invalid_params", message: "Param 'offset' must be an exact integer")
                }
                offset = exact
            default:
                throw GateError(code: "invalid_params", message: "Param 'offset' must be an integer")
            }
            let maxBytes = params["max_bytes"]?.intValue ?? (4 * 1024 * 1024)
            let res = try filesProvider.readFile(path: path, offset: offset, maxBytes: maxBytes)
            return RouteResult(result: res.metadata, binaryPayload: res.data)

        case "files.list":
            guard let path = params["path"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'path'")
            }
            guard ScopePolicy.allowsPath(allowedPaths: caller.allowedPaths, targetPath: path) else {
                throw GateError(code: "scope_denied", message: "Path is outside this token's allowed_paths")
            }
            let limit = params["limit"]?.intValue ?? 200
            let listing = try filesProvider.listDirectory(path: path, limit: limit)
            return RouteResult(result: listing)

        case "pick.file":
            let prompt = params["prompt"]?.stringValue
            let allowMultiple = params["allow_multiple"]?.boolValue ?? false
            let canChooseDirectories = params["can_choose_directories"]?.boolValue ?? false
            let openFD = params["open_fd"]?.boolValue ?? false
            let timeoutS = params["timeout_s"]?.doubleValue ?? 90.0
            let res = try await pickerProvider.pickFile(
                prompt: prompt,
                allowMultiple: allowMultiple,
                canChooseDirectories: canChooseDirectories,
                openFD: openFD,
                timeoutSeconds: timeoutS
            )
            return RouteResult(
                result: res.metadata,
                fdToTransfer: res.fd,
                closeFDAfterSend: true
            )

        case "audit.tail":
            let limit = params["limit"]?.intValue ?? 50
            return RouteResult(result: .object([
                "path": .string(auditLogger.path),
                "entries": encodeToJSONValue(auditLogger.tail(limit: limit))
            ]))

        case "tokens.list":
            return RouteResult(result: .object([
                "tokens": encodeToJSONValue(authenticator.tokenStore.listTokens())
            ]))

        case "tokens.create":
            guard let name = params["name"]?.stringValue else {
                throw GateError(code: "invalid_params", message: "Missing required param 'name'")
            }
            guard let rawScopes = params["scopes"]?.arrayValue else {
                throw GateError(code: "invalid_params", message: "Missing required array param 'scopes'")
            }
            let scopes = rawScopes.compactMap(\.stringValue)
            guard scopes.count == rawScopes.count else {
                throw GateError(code: "invalid_params", message: "All entries in 'scopes' must be strings")
            }
            let allowedPaths = try parseOptionalStringArray(params: params, key: "allowed_paths")
            let allowedApps = try parseOptionalStringArray(params: params, key: "allowed_apps")
            let requireApproval = try parseOptionalStringArray(params: params, key: "require_approval")
            let ttlSeconds = try parseOptionalInt(params: params, key: "ttl_seconds")
            let maxUses = try parseOptionalInt(params: params, key: "max_uses")
            let created = try authenticator.tokenStore.createToken(
                name: name,
                scopes: scopes,
                allowedPaths: allowedPaths,
                allowedApps: allowedApps,
                requireApprovalScopes: requireApproval,
                ttlSeconds: ttlSeconds,
                maxUses: maxUses
            )
            onTokensChange()
            return RouteResult(result: .object([
                "token": .string(created.plaintext),
                "info": encodeToJSONValue(created.info)
            ]))

        case "tokens.revoke":
            let name = params["name"]?.stringValue
            let id = params["id"]?.stringValue
            let revokedRecords = try authenticator.tokenStore.revokeTokenRecords(name: name, id: id)
            let revokedIDs = Set(revokedRecords.map(\.id))
            let revokedHashes = Set(revokedRecords.map(\.tokenHash))
            let abortedStreams = streamRegistry.abortMatching(
                tokenIDs: revokedIDs,
                tokenHashes: revokedHashes,
                reason: "token_revoked"
            )
            onTokensChange()
            if abortedStreams > 0 {
                onStreamCountChange()
            }
            return RouteResult(result: .object([
                "revoked_count": .int(Int64(revokedRecords.count)),
                "aborted_streams": .int(Int64(abortedStreams))
            ]))

        default:
            throw GateError(code: "unknown_op", message: "Unknown operation '\(op)'")
        }
    }

    private func clampQuality(_ value: Double) -> Double {
        max(0.1, min(1.0, value))
    }

    private func parseOptionalStringArray(params: [String: JSONValue], key: String) throws -> [String]? {
        guard let raw = params[key] else { return nil }
        if case .null = raw { return nil }
        guard let arr = raw.arrayValue else {
            throw GateError(code: "invalid_params", message: "Param '\(key)' must be an array of strings")
        }
        var strings: [String] = []
        strings.reserveCapacity(arr.count)
        for item in arr {
            guard let value = item.stringValue else {
                throw GateError(code: "invalid_params", message: "All entries in '\(key)' must be strings")
            }
            strings.append(value)
        }
        return strings
    }

    private func parseOptionalInt(params: [String: JSONValue], key: String) throws -> Int? {
        guard let raw = params[key] else { return nil }
        if case .null = raw { return nil }
        guard case .int(let value) = raw else {
            throw GateError(code: "invalid_params", message: "Param '\(key)' must be an integer")
        }
        guard let exact = Int(exactly: value) else {
            throw GateError(code: "invalid_params", message: "Param '\(key)' is out of range")
        }
        return exact
    }

    private func parseOptionalUInt32(params: [String: JSONValue], key: String) throws -> UInt32? {
        guard let raw = params[key] else { return nil }
        if case .null = raw { return nil }
        guard let value = raw.intValue, let exact = UInt32(exactly: value) else {
            throw GateError(
                code: "invalid_params",
                message: "Param '\(key)' must be a non-negative 32-bit integer"
            )
        }
        return exact
    }

    private func parseOptionalPositiveInt32(params: [String: JSONValue], key: String) throws -> Int32? {
        guard let raw = params[key] else { return nil }
        if case .null = raw { return nil }
        guard let value = raw.intValue, let exact = Int32(exactly: value), exact > 0 else {
            throw GateError(
                code: "invalid_params",
                message: "Param '\(key)' must be a positive 32-bit integer"
            )
        }
        return exact
    }

    private static func redactedTarget(op: String, params: [String: JSONValue]) -> String? {
        switch op {
        case "files.open", "files.read", "files.list":
            return params["path"]?.stringValue
        case "automation.run":
            return params["target_app"]?.stringValue
        case "screen.snap":
            if let wid = params["window_id"]?.intValue {
                return "window:\(wid)"
            }
            if let did = params["display_id"]?.intValue {
                return "display:\(did)"
            }
            return nil
        case "screen.stream.start":
            if let did = params["display_id"]?.intValue {
                return "display:\(did)"
            }
            return nil
        case "audio.record":
            return params["source"]?.stringValue ?? "mic"
        case "camera.snap", "camera.stream.start":
            return params["device_id"]?.stringValue
        case "ax.click":
            if let x = params["x"]?.doubleValue, let y = params["y"]?.doubleValue {
                return String(format: "%.1f,%.1f", x, y)
            }
            return nil
        default:
            return nil
        }
    }

    private func encodeToJSONValue<T: Encodable>(_ value: T) -> JSONValue {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(value),
              let decoded = try? JSONDecoder().decode(JSONValue.self, from: data) else {
            return .null
        }
        return decoded
    }
}

@MainActor
public final class GateAppModel: ObservableObject {
    public static let shared = GateAppModel()

    private static let maxLogEntries = 50

    @Published public private(set) var isRunning: Bool = false
    @Published public private(set) var isPaused: Bool = false
    @Published public private(set) var permissions: PermissionSnapshot = PermissionSnapshot()
    @Published public private(set) var loginItemState: LoginItemState = .unavailable
    @Published public private(set) var tokens: [ScopedTokenInfo] = []
    @Published public private(set) var lastCreatedTokenBanner: String?
    @Published public private(set) var activeCameraStreams: Int = 0
    @Published public private(set) var activeScreenStreams: Int = 0
    @Published public private(set) var httpBridgeRunning: Bool = false
    @Published public private(set) var httpPort: UInt16 = 7337
    @Published public private(set) var tailscaleURL: String? = nil
    @Published public private(set) var logs: [RequestLogEntry] = []
    public let socketPath: String
    public let tokenPath: String
    public let auditLogPath = MacGatePaths.auditLogPath
    @Published public private(set) var lastError: String?

    public var httpBridgeEnabled: Bool { httpBridgeRunning }
    public var httpBridgePort: UInt16? { httpBridgeRunning ? httpPort : nil }

    private let cameraProvider = CameraProvider()
    private let audioProvider = AudioProvider()
    private let screenProvider = ScreenProvider()
    private let accessibilityProvider = AccessibilityProvider()
    private let automationProvider = AutomationProvider()
    private let filesProvider = FilesProvider()
    private let auditLogger = AuditLogger()
    private let approvalGate = ApprovalGate()
    private let pickerProvider = PickerProvider()
    private let loginItemManager = LoginItemManager()
    private let tailscaleHelper = TailscaleHelper()
    private let httpBridgeStateLock = OSAllocatedUnfairLock(
        initialState: HTTPBridgeState(enabled: false, port: 7337, tailscaleURL: nil)
    )
    private let pauseLock = OSAllocatedUnfairLock(initialState: false)
    private let streamRegistry = ActiveStreamRegistry()

    private var authenticator: PeerAuthenticator?
    private var server: SocketServer?
    private var httpServer: HTTPBridgeServer?
    private var refreshTimer: Timer?
    private var tailscaleRefreshTask: Task<Void, Never>?
    private var bannerClearTask: Task<Void, Never>?

    public init(
        socketPath: String = MacGatePaths.socketPath,
        tokenPath: String = MacGatePaths.tokenPath
    ) {
        self.socketPath = socketPath
        self.tokenPath = tokenPath
        refreshPermissions()
    }

    public func start() {
        refreshPermissions()
        guard !isRunning else { return }

        do {
            let auth = try PeerAuthenticator()
            self.authenticator = auth
            let configuredHTTPPort = auth.config.httpPort
            self.httpPort = configuredHTTPPort
            self.httpBridgeStateLock.withLock { state in
                state.enabled = false
                state.port = configuredHTTPPort
                state.tailscaleURL = nil
            }

            let router = GateRouterCore(
                authenticator: auth,
                cameraProvider: cameraProvider,
                audioProvider: audioProvider,
                screenProvider: screenProvider,
                accessibilityProvider: accessibilityProvider,
                automationProvider: automationProvider,
                filesProvider: filesProvider,
                auditLogger: auditLogger,
                approvalGate: approvalGate,
                pickerProvider: pickerProvider,
                loginItemManager: loginItemManager,
                tailscaleHelper: tailscaleHelper,
                httpBridgeEnabled: auth.config.enableHTTPBridge,
                httpBridgePort: auth.config.enableHTTPBridge ? configuredHTTPPort : nil,
                httpBridgeStateLock: httpBridgeStateLock,
                pauseLock: pauseLock,
                streamRegistry: streamRegistry,
                onLog: { [weak self] entry in
                    Task { @MainActor [weak self] in
                        self?.appendLog(entry)
                    }
                },
                onStreamCountChange: { [weak self] in
                    Task { @MainActor [weak self] in
                        self?.updateStreamCounts()
                    }
                },
                onTokensChange: { [weak self] in
                    Task { @MainActor [weak self] in
                        self?.refreshTokens()
                    }
                }
            )

            let sharedHandler: RequestHandler = { request, caller, writer in
                do {
                    let result = try await router.handle(request: request, caller: caller, writer: writer)
                    return .success(result)
                } catch let error as GateError {
                    return .failure(error)
                } catch {
                    return .failure(GateError(code: "internal_error", message: error.localizedDescription))
                }
            }

            let socketServer = SocketServer(
                socketPath: socketPath,
                authenticator: auth,
                handler: sharedHandler
            )
            try socketServer.start()

            self.server = socketServer
            self.isRunning = true
            self.lastError = nil

            if auth.config.enableHTTPBridge {
                let bridge = HTTPBridgeServer(
                    port: configuredHTTPPort,
                    tailscale: tailscaleHelper,
                    handler: sharedHandler
                )
                do {
                    try bridge.start()
                    self.httpServer = bridge
                    self.httpBridgeRunning = true
                    self.httpPort = bridge.port
                    self.httpBridgeStateLock.withLock { state in
                        state.enabled = true
                        state.port = bridge.port
                    }
                    refreshTailscaleURL()
                } catch {
                    self.httpServer = nil
                    self.httpBridgeRunning = false
                    self.tailscaleURL = nil
                    self.httpBridgeStateLock.withLock { state in
                        state.enabled = false
                        state.port = configuredHTTPPort
                        state.tailscaleURL = nil
                    }
                    self.lastError = "HTTP bridge warning (127.0.0.1:\(configuredHTTPPort)): \(error.localizedDescription)"
                }
            } else {
                self.httpServer = nil
                self.httpBridgeRunning = false
                self.tailscaleURL = nil
            }

            refreshTokens()
            updateStreamCounts()
            startRefreshTimer()
        } catch {
            self.lastError = error.localizedDescription
            self.isRunning = false
        }
    }

    public func stop() {
        refreshTimer?.invalidate()
        refreshTimer = nil
        tailscaleRefreshTask?.cancel()
        tailscaleRefreshTask = nil
        bannerClearTask?.cancel()
        bannerClearTask = nil

        httpServer?.stop()
        httpServer = nil
        httpBridgeRunning = false
        tailscaleURL = nil
        httpBridgeStateLock.withLock { state in
            state.enabled = false
            state.tailscaleURL = nil
        }

        server?.stop()
        server = nil

        _ = streamRegistry.abortAll(reason: "stopped")
        cameraProvider.stopAllStreams()
        screenProvider.stopAllStreams()
        audioProvider.stopAllRecordings(reason: "stopped")

        isRunning = false
        updateStreamCounts()
    }

    public func setPaused(_ paused: Bool) {
        pauseLock.withLock { $0 = paused }
        isPaused = paused
        if paused {
            // Seals rings and dispatches socket/teardown callbacks without blocking @MainActor.
            _ = streamRegistry.abortAll(reason: "paused")
            let cam = cameraProvider
            let scr = screenProvider
            let aud = audioProvider
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                cam.stopAllStreams()
                scr.stopAllStreams()
                aud.stopAllRecordings(reason: "paused")
                Task { @MainActor [weak self] in
                    self?.updateStreamCounts()
                }
            }
        }
    }

    public func togglePause() {
        let next = pauseLock.withLock { !$0 }
        setPaused(next)
    }

    public func refreshPermissions() {
        permissions = PermissionSnapshot(
            camera: cameraProvider.permissionStatus(),
            microphone: audioProvider.micPermissionStatus(),
            screenRecording: screenProvider.permissionStatus(),
            accessibility: accessibilityProvider.permissionStatus(),
            fullDiskAccess: filesProvider.fullDiskAccessStatus()
        )
        loginItemState = loginItemManager.status()
        refreshTokens()
        updateStreamCounts()
        if httpBridgeRunning {
            refreshTailscaleURL()
        }
    }

    private func refreshTailscaleURL() {
        guard tailscaleRefreshTask == nil else { return }
        let helper = tailscaleHelper
        let port = httpPort
        tailscaleRefreshTask = Task { @MainActor [weak self] in
            let detected = await Task.detached(priority: .utility) {
                helper.detectServeURL(localPort: port)
            }.value
            guard let self else { return }
            self.tailscaleRefreshTask = nil
            guard !Task.isCancelled, self.httpBridgeRunning, self.httpPort == port else { return }
            self.tailscaleURL = detected
            self.httpBridgeStateLock.withLock { state in
                state.tailscaleURL = detected
            }
        }
    }

    public func requestCamera() {
        Task { [weak self] in
            guard let self else { return }
            _ = await self.cameraProvider.requestPermission()
            self.refreshPermissions()
        }
    }

    public func requestMicrophone() {
        Task { [weak self] in
            guard let self else { return }
            _ = await self.audioProvider.requestMicPermission()
            self.refreshPermissions()
        }
    }

    public func requestScreen() {
        _ = screenProvider.requestPermission()
        refreshPermissions()
    }

    public func requestAccessibility() {
        _ = accessibilityProvider.requestPermission(prompt: true)
        refreshPermissions()
    }

    public func toggleLoginItem() {
        let currentlyEnabled = loginItemState == .enabled
        do {
            loginItemState = try loginItemManager.setEnabled(!currentlyEnabled)
            lastError = nil
        } catch {
            loginItemState = loginItemManager.status()
            lastError = error.localizedDescription
        }
    }

    public func refreshTokens() {
        guard let authenticator else {
            tokens = []
            return
        }
        tokens = authenticator.tokenStore.listTokens()
    }

    @discardableResult
    public func createScopedToken(
        name: String,
        scopes: [String],
        allowedPaths: [String]? = nil,
        allowedApps: [String]? = nil,
        requireApprovalScopes: [String]? = nil,
        ttlSeconds: Int? = nil,
        maxUses: Int? = nil
    ) -> String? {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            lastError = "Token name is required"
            return nil
        }
        guard let authenticator else {
            lastError = "Start server before minting scoped tokens"
            return nil
        }
        do {
            let created = try authenticator.tokenStore.createToken(
                name: trimmed,
                scopes: scopes,
                allowedPaths: allowedPaths,
                allowedApps: allowedApps,
                requireApprovalScopes: requireApprovalScopes,
                ttlSeconds: ttlSeconds,
                maxUses: maxUses
            )
            copyToPasteboard(created.plaintext)
            lastError = nil
            refreshTokens()
            showCreatedTokenBanner("Copied token for \(created.info.name)")
            return created.plaintext
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    public func revokeScopedToken(id: String) {
        guard let authenticator else { return }
        do {
            let revokedRecords = try authenticator.tokenStore.revokeTokenRecords(name: nil, id: id)
            _ = streamRegistry.abortMatching(
                tokenIDs: Set(revokedRecords.map(\.id)),
                tokenHashes: Set(revokedRecords.map(\.tokenHash)),
                reason: "token_revoked"
            )
            lastError = nil
            refreshTokens()
            updateStreamCounts()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func openSystemSettings(_ pane: SettingsPane) {
        guard let url = URL(string: pane.urlString) else { return }
        NSWorkspace.shared.open(url)
    }

    public func copySocketPath() {
        copyToPasteboard(socketPath)
    }

    public func revealAuditLog() {
        let fm = FileManager.default
        let logURL = URL(fileURLWithPath: auditLogPath)
        if fm.fileExists(atPath: auditLogPath) {
            NSWorkspace.shared.activateFileViewerSelecting([logURL])
        } else {
            let dirURL = logURL.deletingLastPathComponent()
            if !fm.fileExists(atPath: dirURL.path) {
                try? fm.createDirectory(
                    at: dirURL,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            }
            NSWorkspace.shared.open(dirURL)
        }
    }

    public func copyTailscaleURL() {
        guard let tailscaleURL, !tailscaleURL.isEmpty else { return }
        copyToPasteboard(tailscaleURL)
    }

    public func copyToken() {
        if let token = authenticator?.token {
            copyToPasteboard(token)
            return
        }
        if let contents = try? String(contentsOfFile: tokenPath, encoding: .utf8) {
            copyToPasteboard(contents.trimmingCharacters(in: .whitespacesAndNewlines))
            return
        }
        lastError = "Token file not available at \(tokenPath)"
    }

    private func updateStreamCounts() {
        activeCameraStreams = cameraProvider.activeStreamCount
        activeScreenStreams = screenProvider.activeStreamCount
    }

    private func appendLog(_ entry: RequestLogEntry) {
        logs.insert(entry, at: 0)
        if logs.count > Self.maxLogEntries {
            logs.removeLast(logs.count - Self.maxLogEntries)
        }
        updateStreamCounts()
    }

    private func startRefreshTimer() {
        refreshTimer?.invalidate()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refreshPermissions()
            }
        }
    }

    private func showCreatedTokenBanner(_ message: String) {
        bannerClearTask?.cancel()
        lastCreatedTokenBanner = message
        bannerClearTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled else { return }
            self?.lastCreatedTokenBanner = nil
        }
    }

    private func copyToPasteboard(_ value: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(value, forType: .string)
    }
}
