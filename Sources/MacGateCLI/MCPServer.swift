import Darwin
import Foundation

// Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
// Dynamically inspects live MacGate status to advertise capabilities in
// InitializeResult.instructions and filter tools/list to authorised + granted tools.
// Strictly newline-delimited JSON on stdout; diagnostics go to stderr only.

final class MCPServer {
    private struct CapabilitySnapshot {
        var online: Bool
        var daemonVersion: String
        var hostName: String
        var transportLabel: String
        var endpoint: String
        var permissions: [String: String]
        var grantedScopes: [String]
        var allowedApps: [String]?
        var allowedPaths: [String]?
        var requireApprovalScopes: [String]?
        var tokenExpiresAt: String?
        var tokenMaxUses: Int?
        var tokenUsesCount: Int?
        var errorMessage: String?
    }

    private let baseConfig: GateClientConfig
    private var cachedToken: String?
    private var allowFallback: Bool
    private var lastSnapshot: CapabilitySnapshot?

    init(config: GateClientConfig) {
        self.baseConfig = config
        self.cachedToken = config.token
        self.allowFallback = config.allowTokenFallback
    }

    func run() -> Int32 {
        var linePtr: UnsafeMutablePointer<CChar>?
        var lineCap: Int = 0
        defer {
            if let linePtr { free(linePtr) }
        }

        while true {
            errno = 0
            let readLen = Darwin.getline(&linePtr, &lineCap, stdin)
            if readLen < 0 {
                if errno == EINTR { continue }
                break
            }
            guard let ptr = linePtr else { break }

            var byteCount = readLen
            while byteCount > 0 && (ptr[byteCount - 1] == 0x0A || ptr[byteCount - 1] == 0x0D) {
                byteCount -= 1
            }
            if byteCount == 0 { continue }

            let data = Data(bytes: ptr, count: byteCount)
            handleLine(data)
        }
        return 0
    }

    private var transportLabel: String {
        if let baseURL = baseConfig.baseURL {
            return "Tailscale HTTPS (\(baseURL))"
        }
        return "local Unix socket"
    }

    private func refreshSnapshot(timeoutSeconds: Double = 4.0) -> CapabilitySnapshot {
        let client = makeClient(timeoutSeconds: min(baseConfig.timeoutSeconds, timeoutSeconds))
        defer {
            syncFallback(from: client)
            client.close()
        }

        do {
            let reply = try client.request(op: "status")
            let snap = Self.parseSnapshot(
                from: reply.result,
                transportLabel: transportLabel,
                endpoint: baseConfig.endpoint
            )
            lastSnapshot = snap
            return snap
        } catch {
            let snap = CapabilitySnapshot(
                online: false,
                daemonVersion: "0.2.0",
                hostName: "Mac",
                transportLabel: transportLabel,
                endpoint: baseConfig.endpoint,
                permissions: [:],
                grantedScopes: [],
                allowedApps: nil,
                allowedPaths: nil,
                requireApprovalScopes: nil,
                tokenExpiresAt: nil,
                tokenMaxUses: nil,
                tokenUsesCount: nil,
                errorMessage: "\(error)"
            )
            lastSnapshot = snap
            fputs("[macgate mcp] status probe failed: \(error)\n", stderr)
            return snap
        }
    }

    private static func parseSnapshot(
        from status: [String: Any],
        transportLabel: String,
        endpoint: String
    ) -> CapabilitySnapshot {
        let rawHost = (status["host_name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let hostName = (rawHost?.isEmpty == false) ? rawHost! : "Mac"
        let rawVer = (status["version"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let daemonVersion = (rawVer?.isEmpty == false) ? rawVer! : "0.2.0"

        var permissions: [String: String] = [:]
        if let rawPerms = status["permissions"] as? [String: Any] {
            for (k, v) in rawPerms {
                if let s = v as? String {
                    permissions[k] = s
                }
            }
        }

        let caller = status["caller"] as? [String: Any]
        let grantedScopes = (caller?["granted_scopes"] as? [String]) ?? []

        func nonEmptyStrings(_ key: String) -> [String]? {
            guard let arr = caller?[key] as? [String] else { return nil }
            let cleaned = arr.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            return cleaned.isEmpty ? nil : cleaned
        }

        let allowedApps = nonEmptyStrings("allowed_apps")
        let allowedPaths = nonEmptyStrings("allowed_paths")
        let requireApprovalScopes = nonEmptyStrings("require_approval_scopes")
        let rawExpiry = (caller?["token_expires_at"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let tokenExpiresAt = (rawExpiry?.isEmpty == false) ? rawExpiry : nil
        let tokenMaxUses = (caller?["token_max_uses"] as? NSNumber)?.intValue
        let tokenUsesCount = (caller?["token_uses_count"] as? NSNumber)?.intValue

        return CapabilitySnapshot(
            online: true,
            daemonVersion: daemonVersion,
            hostName: hostName,
            transportLabel: transportLabel,
            endpoint: endpoint,
            permissions: permissions,
            grantedScopes: grantedScopes,
            allowedApps: allowedApps,
            allowedPaths: allowedPaths,
            requireApprovalScopes: requireApprovalScopes,
            tokenExpiresAt: tokenExpiresAt,
            tokenMaxUses: tokenMaxUses,
            tokenUsesCount: tokenUsesCount,
            errorMessage: nil
        )
    }

    private static func scopeAllows(_ granted: [String], required: String) -> Bool {
        if granted.contains("*") { return true }
        if granted.contains(required) { return true }
        if let colon = required.firstIndex(of: ":") {
            let parent = String(required[..<colon])
            if granted.contains(parent) { return true }
        }
        return false
    }

    private static func isToolAllowed(name: String, snapshot: CapabilitySnapshot) -> Bool {
        if name == "macgate_status" { return true }
        guard snapshot.online else { return false }

        let scopes = snapshot.grantedScopes
        let perms = snapshot.permissions
        let hasPerm: (String) -> Bool = { perms[$0] == "granted" }

        switch name {
        case "macgate_camera_list", "macgate_camera_snap":
            return scopeAllows(scopes, required: "camera:snap") && hasPerm("camera")
        case "macgate_screen_displays", "macgate_screen_snap":
            return scopeAllows(scopes, required: "screen:snap") && hasPerm("screen_recording")
        case "macgate_audio_devices":
            return scopeAllows(scopes, required: "audio:mic")
        case "macgate_audio_record":
            let micReady = scopeAllows(scopes, required: "audio:mic") && hasPerm("microphone")
            let sysReady = scopeAllows(scopes, required: "audio:system") && hasPerm("screen_recording")
            return micReady || sysReady
        case "macgate_ax_focused", "macgate_ax_windows":
            return scopeAllows(scopes, required: "ax:read") && hasPerm("accessibility")
        case "macgate_ax_click", "macgate_ax_type", "macgate_ax_hotkey", "macgate_ax_action":
            return scopeAllows(scopes, required: "ax:write") && hasPerm("accessibility")
        case "macgate_automation_run":
            if let apps = snapshot.allowedApps, !apps.isEmpty {
                return false
            }
            return scopeAllows(scopes, required: "automation")
        case "macgate_files_list", "macgate_files_read":
            return scopeAllows(scopes, required: "files:read")
        case "macgate_pick_file":
            return scopeAllows(scopes, required: "pick") || scopeAllows(scopes, required: "files:read")
        default:
            return false
        }
    }

    private static func readyCapabilitiesList(for snapshot: CapabilitySnapshot) -> String {
        let scopes = snapshot.grantedScopes
        let perms = snapshot.permissions
        var items: [String] = []

        if scopeAllows(scopes, required: "camera:snap") && perms["camera"] == "granted" {
            items.append("camera")
        }
        if scopeAllows(scopes, required: "screen:snap") && perms["screen_recording"] == "granted" {
            items.append("screen capture")
        }

        let micReady = scopeAllows(scopes, required: "audio:mic") && perms["microphone"] == "granted"
        let sysReady = scopeAllows(scopes, required: "audio:system") && perms["screen_recording"] == "granted"
        if micReady && sysReady {
            items.append("audio (mic & system)")
        } else if micReady {
            items.append("audio (mic)")
        } else if sysReady {
            items.append("audio (system)")
        } else if scopeAllows(scopes, required: "audio:mic") {
            items.append("audio devices")
        }

        let axRead = scopeAllows(scopes, required: "ax:read") && perms["accessibility"] == "granted"
        let axWrite = scopeAllows(scopes, required: "ax:write") && perms["accessibility"] == "granted"
        if axRead && axWrite {
            items.append("accessibility read/control")
        } else if axRead {
            items.append("accessibility read")
        } else if axWrite {
            items.append("accessibility control")
        }

        if scopeAllows(scopes, required: "automation") && (snapshot.allowedApps?.isEmpty ?? true) {
            items.append("AppleScript automation")
        }
        if scopeAllows(scopes, required: "files:read") {
            items.append(perms["full_disk_access"] == "granted" ? "files (with Full Disk Access)" : "files")
        }
        if scopeAllows(scopes, required: "pick") || scopeAllows(scopes, required: "files:read") {
            items.append("Powerbox file picker")
        }

        return items.isEmpty ? "status only" : items.joined(separator: ", ")
    }

    private static func buildInstructions(for snapshot: CapabilitySnapshot) -> String {
        if snapshot.online {
            let readyList = readyCapabilitiesList(for: snapshot)
            var parts: [String] = [
                "MacGate is online on \(snapshot.hostName) via \(snapshot.transportLabel). Pre-authorised capabilities ready to call right now with zero macOS permission prompts (works from both Mac and Linux): \(readyList). Call macgate_* tools directly rather than assuming Linux or macOS TCC blocks access."
            ]
            if let apps = snapshot.allowedApps, !apps.isEmpty {
                parts.append("Restricted to apps: \(apps.joined(separator: ", ")) (full-display screenshots are disabled; pass window_id for an allowed app).")
            }
            if let paths = snapshot.allowedPaths, !paths.isEmpty {
                parts.append("File access restricted to paths: \(paths.joined(separator: ", ")).")
            }
            if let approvals = snapshot.requireApprovalScopes, !approvals.isEmpty {
                parts.append("Interactive Touch ID approval required for scopes: \(approvals.joined(separator: ", ")).")
            }
            if snapshot.tokenMaxUses != nil || snapshot.tokenExpiresAt != nil {
                var budget: [String] = []
                if let maxUses = snapshot.tokenMaxUses {
                    let used = snapshot.tokenUsesCount ?? 0
                    let remaining = max(0, maxUses - used)
                    budget.append("\(remaining)/\(maxUses) uses remaining")
                }
                if let expiresAt = snapshot.tokenExpiresAt {
                    budget.append("expires at \(expiresAt)")
                }
                parts.append("Token limits: \(budget.joined(separator: ", ")).")
            }
            return parts.joined(separator: " ")
        }
        let errMsg = snapshot.errorMessage ?? "unreachable"
        return "MacGate is configured for \(snapshot.endpoint) but is currently unreachable (\(errMsg)). Call macgate_status to recheck connectivity."
    }

    private static func filteredToolDefinitions(for snapshot: CapabilitySnapshot) -> [[String: Any]] {
        let all = toolDefinitions()
        if !snapshot.online {
            guard var statusTool = all.first(where: { ($0["name"] as? String) == "macgate_status" }) else {
                return []
            }
            let baseDesc = (statusTool["description"] as? String) ?? ""
            statusTool["description"] = "[MacGate offline at \(snapshot.endpoint)] \(baseDesc)"
            return [statusTool]
        }

        let fdaGranted = snapshot.permissions["full_disk_access"] == "granted"
        let micReady = scopeAllows(snapshot.grantedScopes, required: "audio:mic") && snapshot.permissions["microphone"] == "granted"
        let sysReady = scopeAllows(snapshot.grantedScopes, required: "audio:system") && snapshot.permissions["screen_recording"] == "granted"

        var out: [[String: Any]] = []
        for var tool in all {
            guard let name = tool["name"] as? String, isToolAllowed(name: name, snapshot: snapshot) else {
                continue
            }
            var desc = (tool["description"] as? String) ?? ""
            if (name == "macgate_files_list" || name == "macgate_files_read") && fdaGranted {
                desc += " Full Disk Access is granted."
            } else if name == "macgate_screen_snap", let apps = snapshot.allowedApps, !apps.isEmpty {
                desc += " Restricted to apps: \(apps.joined(separator: ", ")); pass window_id for an allowed app."
            } else if name == "macgate_audio_record" {
                if micReady && !sysReady {
                    desc += " Currently ready source: mic."
                } else if sysReady && !micReady {
                    desc += " Currently ready source: system."
                }
            }
            tool["description"] = "[Live on \(snapshot.hostName), pre-authorised] \(desc)"
            out.append(tool)
        }
        return out
    }

    private func handleLine(_ data: Data) {
        let rawObj: Any
        do {
            rawObj = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            writeError(id: NSNull(), code: -32700, message: "Parse error: \(error.localizedDescription)")
            return
        }

        guard let msg = rawObj as? [String: Any] else {
            writeError(id: NSNull(), code: -32600, message: "Invalid Request: expected JSON object")
            return
        }

        let id = msg["id"]
        guard let method = msg["method"] as? String else {
            if let id {
                writeError(id: id, code: -32600, message: "Invalid Request: missing method")
            }
            return
        }

        let params = (msg["params"] as? [String: Any]) ?? [:]

        // Notifications have no id and receive no response.
        guard let requestID = id else {
            return
        }

        switch method {
        case "initialize":
            let clientVersion = (params["protocolVersion"] as? String) ?? "2024-11-05"
            let snapshot = refreshSnapshot()
            let result: [String: Any] = [
                "protocolVersion": clientVersion,
                "capabilities": [
                    "tools": [String: Any]()
                ],
                "serverInfo": [
                    "name": "macgate",
                    "version": snapshot.daemonVersion
                ],
                "instructions": Self.buildInstructions(for: snapshot)
            ]
            writeResult(id: requestID, result: result)

        case "ping":
            writeResult(id: requestID, result: [String: Any]())

        case "tools/list":
            let snapshot = refreshSnapshot()
            writeResult(id: requestID, result: ["tools": Self.filteredToolDefinitions(for: snapshot)])

        case "tools/call":
            let name = (params["name"] as? String) ?? ""
            let args = (params["arguments"] as? [String: Any]) ?? [:]
            if name.isEmpty {
                writeError(id: requestID, code: -32602, message: "Missing tool name")
                return
            }
            let callResult = callTool(name: name, args: args)
            writeResult(id: requestID, result: callResult)

        default:
            writeError(id: requestID, code: -32601, message: "Method not found: \(method)")
        }
    }

    private func makeClient(timeoutSeconds: Double = 30.0) -> SocketClient {
        let cfg = GateClientConfig(
            socketPath: baseConfig.socketPath,
            baseURL: baseConfig.baseURL,
            token: cachedToken,
            allowTokenFallback: allowFallback,
            timeoutSeconds: timeoutSeconds
        )
        return SocketClient(config: cfg)
    }

    private func syncFallback(from client: SocketClient) {
        if cachedToken == nil && client.config.token != nil {
            cachedToken = client.config.token
            allowFallback = false
        }
    }

    private func jsonText(_ obj: Any) -> String {
        guard JSONSerialization.isValidJSONObject(obj),
              let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
              let str = String(data: data, encoding: .utf8) else {
            return String(describing: obj)
        }
        return str
    }

    private func textContent(_ text: String, isError: Bool = false) -> [String: Any] {
        [
            "content": [
                ["type": "text", "text": text]
            ],
            "isError": isError
        ]
    }

    private enum ToolArgError: Error, CustomStringConvertible {
        case invalidNumber(key: String, reason: String)

        var description: String {
            switch self {
            case .invalidNumber(let key, let reason):
                return "Invalid parameter '\(key)': \(reason)"
            }
        }
    }

    private static func optDouble(_ args: [String: Any], key: String, default defaultValue: Double) throws -> Double {
        guard let raw = args[key], !(raw is NSNull) else {
            return defaultValue
        }
        guard let num = raw as? NSNumber else {
            throw ToolArgError.invalidNumber(key: key, reason: "expected a number")
        }
        if CFGetTypeID(num) == CFBooleanGetTypeID() {
            throw ToolArgError.invalidNumber(key: key, reason: "expected a number, got boolean")
        }
        let val = num.doubleValue
        guard val.isFinite else {
            throw ToolArgError.invalidNumber(key: key, reason: "expected a finite number")
        }
        return val
    }

    private static func optInt(_ args: [String: Any], key: String, default defaultValue: Int) throws -> Int {
        guard let raw = args[key], !(raw is NSNull) else {
            return defaultValue
        }
        guard let num = raw as? NSNumber else {
            throw ToolArgError.invalidNumber(key: key, reason: "expected an integer")
        }
        if CFGetTypeID(num) == CFBooleanGetTypeID() {
            throw ToolArgError.invalidNumber(key: key, reason: "expected an integer, got boolean")
        }
        let val = num.doubleValue
        guard val.isFinite, val.rounded() == val, val >= Double(Int.min), val <= Double(Int.max) else {
            throw ToolArgError.invalidNumber(key: key, reason: "expected an integer")
        }
        return num.intValue
    }

    private func callTool(name: String, args: [String: Any]) -> [String: Any] {
        let timeout: Double
        do {
            if name == "macgate_audio_record" {
                let secs = min(max(0.0, try Self.optDouble(args, key: "seconds", default: 3.0)), 60.0)
                timeout = max(30.0, secs + 45.0)
            } else if name == "macgate_automation_run" {
                let secs = min(max(0.0, try Self.optDouble(args, key: "timeout_s", default: 10.0)), 60.0)
                timeout = max(30.0, secs + 40.0)
            } else if name == "macgate_ax_type" {
                let text = (args["text"] as? String) ?? ""
                let delayMs = min(max(0, try Self.optInt(args, key: "delay_ms", default: 4)), 100)
                timeout = min(180.0, max(30.0, Double(text.count) * (Double(delayMs) + 5.0) / 1000.0 + 45.0))
            } else if name == "macgate_pick_file" {
                timeout = max(baseConfig.timeoutSeconds, 120.0)
            } else {
                timeout = baseConfig.timeoutSeconds
            }
        } catch {
            fputs("[macgate mcp] tool \(name) invalid argument: \(error)\n", stderr)
            return textContent("\(error)", isError: true)
        }

        let client = makeClient(timeoutSeconds: timeout)
        defer {
            syncFallback(from: client)
            client.close()
        }

        do {
            switch name {
            case "macgate_status":
                let reply = try client.request(op: "status")
                lastSnapshot = Self.parseSnapshot(
                    from: reply.result,
                    transportLabel: transportLabel,
                    endpoint: baseConfig.endpoint
                )
                return textContent(jsonText(reply.result))

            case "macgate_camera_list":
                let reply = try client.request(op: "camera.list")
                return textContent(jsonText(reply.rawResult))

            case "macgate_camera_snap":
                var params: [String: Any] = [:]
                if let dev = args["device_id"] as? String, !dev.isEmpty { params["device_id"] = dev }
                if let q = args["quality"] { params["quality"] = q }
                let reply = try client.request(op: "camera.snap", params: params)

                if let outPath = (args["output_path"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !outPath.isEmpty {
                    let expanded = (outPath as NSString).expandingTildeInPath
                    try reply.binary.write(to: URL(fileURLWithPath: expanded), options: .atomic)
                    var meta = reply.result
                    meta["output_path"] = expanded
                    meta["bytes"] = reply.binary.count
                    return textContent(jsonText(meta))
                }
                var meta = reply.result
                meta["bytes"] = reply.binary.count
                return [
                    "content": [
                        [
                            "type": "image",
                            "data": reply.binary.base64EncodedString(),
                            "mimeType": "image/jpeg"
                        ],
                        [
                            "type": "text",
                            "text": jsonText(meta)
                        ]
                    ],
                    "isError": false
                ]

            case "macgate_screen_displays":
                let reply = try client.request(op: "screen.displays")
                return textContent(jsonText(reply.result))

            case "macgate_screen_snap":
                var params: [String: Any] = [:]
                if let d = args["display_id"] { params["display_id"] = d }
                if let w = args["window_id"] { params["window_id"] = w }
                let fmt = ((args["format"] as? String) ?? "png").lowercased()
                params["format"] = fmt
                if let q = args["quality"] { params["quality"] = q }
                let reply = try client.request(op: "screen.snap", params: params)
                let mime = (fmt == "jpeg" || fmt == "jpg") ? "image/jpeg" : "image/png"

                if let outPath = (args["output_path"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !outPath.isEmpty {
                    let expanded = (outPath as NSString).expandingTildeInPath
                    try reply.binary.write(to: URL(fileURLWithPath: expanded), options: .atomic)
                    var meta = reply.result
                    meta["output_path"] = expanded
                    meta["bytes"] = reply.binary.count
                    return textContent(jsonText(meta))
                }
                var meta = reply.result
                meta["bytes"] = reply.binary.count
                return [
                    "content": [
                        [
                            "type": "image",
                            "data": reply.binary.base64EncodedString(),
                            "mimeType": mime
                        ],
                        [
                            "type": "text",
                            "text": jsonText(meta)
                        ]
                    ],
                    "isError": false
                ]

            case "macgate_audio_devices":
                let reply = try client.request(op: "audio.devices")
                return textContent(jsonText(reply.rawResult))

            case "macgate_audio_record":
                var params: [String: Any] = [:]
                if let src = args["source"] as? String, !src.isEmpty { params["source"] = src }
                if let secs = args["seconds"], !(secs is NSNull) { params["seconds"] = secs }
                if let sr = args["sample_rate"], !(sr is NSNull) { params["sample_rate"] = sr }
                let reply = try client.request(op: "audio.record", params: params)

                let destPath: String
                if let outPath = (args["output_path"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !outPath.isEmpty {
                    destPath = (outPath as NSString).expandingTildeInPath
                } else {
                    destPath = FileManager.default.temporaryDirectory
                        .appendingPathComponent("macgate-audio-\(UUID().uuidString).wav").path
                }
                try reply.binary.write(to: URL(fileURLWithPath: destPath), options: .atomic)
                var meta = reply.result
                meta["output_path"] = destPath
                meta["bytes"] = reply.binary.count
                return textContent(jsonText(meta))

            case "macgate_ax_focused":
                var params: [String: Any] = [:]
                if let d = args["max_depth"] { params["max_depth"] = d }
                if let n = args["max_nodes"] { params["max_nodes"] = n }
                let reply = try client.request(op: "ax.focused", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_ax_windows":
                var params: [String: Any] = [:]
                if let m = args["max_apps"] { params["max_apps"] = m }
                let reply = try client.request(op: "ax.windows", params: params)
                return textContent(jsonText(reply.rawResult))

            case "macgate_ax_click":
                var params: [String: Any] = [:]
                if let x = args["x"] { params["x"] = x }
                if let y = args["y"] { params["y"] = y }
                if let b = args["button"] { params["button"] = b }
                if let c = args["clicks"] { params["clicks"] = c }
                let reply = try client.request(op: "ax.click", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_ax_type":
                var params: [String: Any] = [:]
                if let t = args["text"], !(t is NSNull) { params["text"] = t }
                if let d = args["delay_ms"], !(d is NSNull) { params["delay_ms"] = d }
                let reply = try client.request(op: "ax.type", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_ax_hotkey":
                var params: [String: Any] = [:]
                if let k = args["key"] { params["key"] = k }
                if let mods = args["modifiers"] { params["modifiers"] = mods }
                let reply = try client.request(op: "ax.hotkey", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_ax_action":
                var params: [String: Any] = [:]
                if let a = args["action"] { params["action"] = a }
                if let p = args["pid"] { params["pid"] = p }
                if let wt = args["window_title"] { params["window_title"] = wt }
                if let r = args["role"] { params["role"] = r }
                if let t = args["title"] { params["title"] = t }
                let reply = try client.request(op: "ax.action", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_automation_run":
                var params: [String: Any] = [:]
                if let s = args["script"], !(s is NSNull) { params["script"] = s }
                if let app = args["target_app"], !(app is NSNull) { params["target_app"] = app }
                if let t = args["timeout_s"], !(t is NSNull) { params["timeout_s"] = t }
                let reply = try client.request(op: "automation.run", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_files_list":
                var params: [String: Any] = [:]
                if let p = args["path"] { params["path"] = p }
                if let l = args["limit"] { params["limit"] = l }
                let reply = try client.request(op: "files.list", params: params)
                return textContent(jsonText(reply.result))

            case "macgate_files_read":
                var params: [String: Any] = [:]
                if let p = args["path"] { params["path"] = p }
                if let o = args["offset"] { params["offset"] = o }
                if let m = args["max_bytes"] { params["max_bytes"] = m }
                // Uses files.read binary RPC so it works identically over Unix sockets and HTTPS.
                let reply = try client.request(op: "files.read", params: params)

                var meta = reply.result
                let containsNul = reply.binary.contains(0)
                if !containsNul, let utf8 = String(data: reply.binary, encoding: .utf8) {
                    meta["is_base64"] = false
                    meta["content"] = utf8
                } else {
                    meta["is_base64"] = true
                    meta["content"] = reply.binary.base64EncodedString()
                }
                return textContent(jsonText(meta))

            case "macgate_pick_file":
                var params: [String: Any] = [:]
                if let prompt = args["prompt"] as? String, !prompt.isEmpty { params["prompt"] = prompt }
                if let multi = args["allow_multiple"] { params["allow_multiple"] = multi }
                if let dirs = args["can_choose_directories"] { params["can_choose_directories"] = dirs }
                let reply = try client.request(op: "pick.file", params: params)
                return textContent(jsonText(reply.result))

            default:
                return textContent("Unknown tool: \(name)", isError: true)
            }
        } catch {
            fputs("[macgate mcp] tool \(name) failed: \(error)\n", stderr)
            return textContent("Error: \(error)", isError: true)
        }
    }

    private func writeResult(id: Any, result: [String: Any]) {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        ]
        writeJSONLine(payload)
    }

    private func writeError(id: Any, code: Int, message: String) {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "error": [
                "code": code,
                "message": message
            ]
        ]
        writeJSONLine(payload)
    }

    private func writeJSONLine(_ obj: [String: Any]) {
        do {
            var data = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
            data.append(0x0A)
            data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < data.count {
                    let n = Darwin.write(STDOUT_FILENO, base.advanced(by: written), data.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        fputs("[macgate mcp] stdout write failed: \(String(cString: strerror(errno)))\n", stderr)
                        break
                    }
                    if n == 0 { break }
                    written += n
                }
            }
        } catch {
            fputs("[macgate mcp] JSON encode failed: \(error)\n", stderr)
        }
    }

    private static func toolAnnotations(
        readOnly: Bool,
        destructive: Bool,
        idempotent: Bool
    ) -> [String: Bool] {
        [
            "readOnlyHint": readOnly,
            "destructiveHint": destructive,
            "idempotentHint": idempotent
        ]
    }

    private static func schema(
        properties: [String: Any] = [:],
        required: [String] = []
    ) -> [String: Any] {
        var s: [String: Any] = [
            "type": "object",
            "properties": properties
        ]
        if !required.isEmpty {
            s["required"] = required
        }
        return s
    }

    private static func toolDefinitions() -> [[String: Any]] {
        [
            [
                "name": "macgate_status",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "Return MacGate daemon status, caller identity, active streams, and macOS TCC permission states.",
                "inputSchema": schema()
            ],
            [
                "name": "macgate_camera_list",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "List available video capture devices on the Mac.",
                "inputSchema": schema()
            ],
            [
                "name": "macgate_camera_snap",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Capture a JPEG snapshot from the Mac camera. Returns an image content block unless output_path is specified.",
                "inputSchema": schema(properties: [
                    "device_id": ["type": "string", "description": "Optional AVCaptureDevice unique ID."],
                    "quality": ["type": "number", "description": "JPEG quality from 0.1 to 1.0 (default 0.85)."],
                    "output_path": ["type": "string", "description": "Optional path to save the JPEG file instead of returning base64."]
                ])
            ],
            [
                "name": "macgate_screen_displays",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "List connected displays and visible windows.",
                "inputSchema": schema()
            ],
            [
                "name": "macgate_screen_snap",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Capture a screenshot of a display or window. Returns an image content block unless output_path is specified.",
                "inputSchema": schema(properties: [
                    "display_id": ["type": "integer", "description": "Optional CGDirectDisplayID."],
                    "window_id": ["type": "integer", "description": "Optional CGWindowID."],
                    "format": ["type": "string", "enum": ["png", "jpeg"], "description": "Output image format (default png)."],
                    "quality": ["type": "number", "description": "JPEG quality from 0.1 to 1.0 when format is jpeg."],
                    "output_path": ["type": "string", "description": "Optional path to save the image instead of returning base64."]
                ])
            ],
            [
                "name": "macgate_audio_devices",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "List available audio input devices on the Mac.",
                "inputSchema": schema()
            ],
            [
                "name": "macgate_audio_record",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Record microphone or system audio to a 16-bit PCM WAV file and return its path and level metadata.",
                "inputSchema": schema(properties: [
                    "source": ["type": "string", "enum": ["mic", "system"], "description": "Audio source (default mic)."],
                    "seconds": ["type": "number", "description": "Recording duration in seconds (0.2 to 60, default 3.0)."],
                    "sample_rate": ["type": "integer", "description": "Sample rate in Hz (8000 to 48000)."],
                    "output_path": ["type": "string", "description": "Optional destination WAV path; defaults to a temp file."]
                ])
            ],
            [
                "name": "macgate_ax_focused",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "Inspect the frontmost application, focused window, focused element, and bounded Accessibility UI tree.",
                "inputSchema": schema(properties: [
                    "max_depth": ["type": "integer", "description": "Maximum UI tree depth (default 4)."],
                    "max_nodes": ["type": "integer", "description": "Maximum UI nodes to return (default 80)."]
                ])
            ],
            [
                "name": "macgate_ax_windows",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "List visible windows across running applications via Accessibility.",
                "inputSchema": schema(properties: [
                    "max_apps": ["type": "integer", "description": "Maximum running apps to scan (default 20)."]
                ])
            ],
            [
                "name": "macgate_ax_click",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Synthesise a mouse click at screen coordinates via CGEvent.",
                "inputSchema": schema(
                    properties: [
                        "x": ["type": "number", "description": "Screen X coordinate."],
                        "y": ["type": "number", "description": "Screen Y coordinate."],
                        "button": ["type": "string", "enum": ["left", "right", "center"], "description": "Mouse button (default left)."],
                        "clicks": ["type": "integer", "description": "Click count 1 to 3 (default 1)."]
                    ],
                    required: ["x", "y"]
                )
            ],
            [
                "name": "macgate_ax_type",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Type UTF-8 text into the focused UI element via CGEvent.",
                "inputSchema": schema(
                    properties: [
                        "text": ["type": "string", "description": "Text to type."],
                        "delay_ms": ["type": "integer", "description": "Delay between characters in milliseconds (0 to 100)."]
                    ],
                    required: ["text"]
                )
            ],
            [
                "name": "macgate_ax_hotkey",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Press a keyboard shortcut combo (modifiers: cmd, ctrl, opt, shift).",
                "inputSchema": schema(
                    properties: [
                        "key": ["type": "string", "description": "Key name (e.g. a, c, v, return, tab, escape, space)."],
                        "modifiers": ["type": "array", "items": ["type": "string"], "description": "Modifier names (cmd, ctrl, opt, shift)."]
                    ],
                    required: ["key"]
                )
            ],
            [
                "name": "macgate_ax_action",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Perform a safe logged Accessibility action (raise window or press button).",
                "inputSchema": schema(
                    properties: [
                        "action": ["type": "string", "enum": ["raise", "press"], "description": "Action to perform."],
                        "pid": ["type": "integer", "description": "Target process ID."],
                        "window_title": ["type": "string", "description": "Window title filter."],
                        "role": ["type": "string", "description": "AX role filter (e.g. AXButton)."],
                        "title": ["type": "string", "description": "Element title filter."]
                    ],
                    required: ["action"]
                )
            ],
            [
                "name": "macgate_automation_run",
                "annotations": toolAnnotations(readOnly: false, destructive: true, idempotent: false),
                "description": "Run AppleScript via NSAppleScript and return its output and duration.",
                "inputSchema": schema(
                    properties: [
                        "script": ["type": "string", "description": "AppleScript source code."],
                        "target_app": ["type": "string", "description": "Optional target application name."],
                        "timeout_s": ["type": "number", "description": "Timeout in seconds (1 to 60, default 10)."]
                    ],
                    required: ["script"]
                )
            ],
            [
                "name": "macgate_files_list",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "List directory entries on the Mac via MacGate.",
                "inputSchema": schema(
                    properties: [
                        "path": ["type": "string", "description": "Directory path to list."],
                        "limit": ["type": "integer", "description": "Maximum entries to return (default 200)."]
                    ],
                    required: ["path"]
                )
            ],
            [
                "name": "macgate_files_read",
                "annotations": toolAnnotations(readOnly: true, destructive: false, idempotent: true),
                "description": "Read a file from the Mac via MacGate. Returns UTF-8 text or base64 with is_base64 indicator.",
                "inputSchema": schema(
                    properties: [
                        "path": ["type": "string", "description": "File path to read."],
                        "offset": ["type": "integer", "description": "Byte offset to start reading (default 0)."],
                        "max_bytes": ["type": "integer", "description": "Maximum bytes to read (default 4194304)."]
                    ],
                    required: ["path"]
                )
            ],
            [
                "name": "macgate_pick_file",
                "annotations": toolAnnotations(readOnly: false, destructive: false, idempotent: false),
                "description": "Show a native macOS Powerbox file/folder picker (NSOpenPanel) without requiring Full Disk Access. Returns chosen paths or cancelled=true.",
                "inputSchema": schema(properties: [
                    "prompt": ["type": "string", "description": "Optional prompt label shown in the picker button/title."],
                    "allow_multiple": ["type": "boolean", "description": "Allow selecting multiple items (default false)."],
                    "can_choose_directories": ["type": "boolean", "description": "Allow selecting directories (default false)."]
                ])
            ]
        ]
    }
}
