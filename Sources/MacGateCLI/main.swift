import Darwin
import Foundation

private struct GlobalOptions {
    var url: String?
    var host: String?
    var socketPath: String?
    var token: String?
    var noToken: Bool = false
    var jsonOutput: Bool = false
    var showHelp: Bool = false
    var args: [String] = []
}

private func parseGlobalOptions(_ rawArgs: [String]) throws -> GlobalOptions {
    var opts = GlobalOptions()
    var i = 0
    var endOfFlags = false
    while i < rawArgs.count {
        let arg = rawArgs[i]
        if endOfFlags {
            opts.args.append(arg)
            i += 1
            continue
        }
        switch arg {
        case "--":
            endOfFlags = true
        case "--url":
            i += 1
            guard i < rawArgs.count else { throw GateError.usage("--url requires an HTTP(S) URL") }
            opts.url = rawArgs[i]
        case "--host":
            i += 1
            guard i < rawArgs.count else { throw GateError.usage("--host requires a node or Tailscale peer name") }
            opts.host = rawArgs[i]
        case "--socket":
            i += 1
            guard i < rawArgs.count else { throw GateError.usage("--socket requires a path") }
            opts.socketPath = rawArgs[i]
        case "--token":
            i += 1
            guard i < rawArgs.count else { throw GateError.usage("--token requires a value") }
            opts.token = rawArgs[i]
        case "--no-token":
            opts.noToken = true
        case "--json":
            opts.jsonOutput = true
        case "-h", "--help":
            opts.showHelp = true
        default:
            opts.args.append(arg)
        }
        i += 1
    }
    return opts
}

private func printUsage() {
    let text = """
    Usage: macgate [global-options] <command> [args]

    Global options:
      --url URL              Connect via HTTPS bridge URL (or MAC_GATE_URL)
      --host NAME            Connect to named client.json node or Tailscale peer
      --socket PATH          Override gate.sock path (or MAC_GATE_SOCKET)
      --token TOKEN          Override bearer/scoped token (or MAC_GATE_TOKEN)
      --no-token             Disable token auth and rely on Team-ID LOCAL_PEERTOKEN
      --json                 Output structured JSON
      -h, --help             Show this help message

    Commands:
      nodes                  Discover local, configured, and Tailscale MacGate nodes
      status
      camera list
      camera snap [-o PATH] [--device ID] [--quality Q]
      camera stream [--seconds N] [--fps N] [--device ID]
      screen displays
      screen snap [-o PATH] [--display ID] [--window ID] [--format png|jpeg] [--quality Q]
      screen stream [--seconds N] [--fps N] [--display ID]
      audio devices
      audio record [-o PATH] [--source mic|system] [--seconds N] [--sample-rate N]
      ax focused [--max-depth N] [--max-nodes N]
      ax windows [--max-apps N]
      ax click --x X --y Y [--button left|right|center] [--clicks N]
      ax type <text> [--delay-ms N]
      ax hotkey <key> [--mod M]... [--modifiers cmd,shift]
      ax action <raise|press> [--pid PID] [--window-title T] [--role R] [--title T]
      automation run <script> [--app APP] [--timeout N]
      files list <path> [--limit N]
      files open <path> [-o PATH]
      files read <path> [-o PATH] [--offset N] [--max-bytes N]
      tokens list
      tokens create --name NAME --scopes s1,s2 [--paths p1,p2] [--apps a1,a2] [--ttl DUR] [--uses N] [--require-approval s1,s2]
      tokens revoke [--name NAME | --id ID]
      audit [--limit N]
      pick file [--prompt TEXT] [--multiple] [--dirs] [--open-fd -o PATH]
      init [--check] [--tailscale-port PORT] [--remote-name NAME] [--scopes s1,s2] [--ttl DUR] [--apps a1,a2] [--print-mcp]
      mcp                    Start MCP JSON-RPC 2.0 server over stdio
    """
    print(text)
}

private func printJSON(_ obj: Any) throws {
    let data = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys])
    writeStdout(data)
    writeStdout(Data([0x0A]))
}

private func writeStdout(_ data: Data) {
    data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var written = 0
        while written < data.count {
            let n = Darwin.write(STDOUT_FILENO, base.advanced(by: written), data.count - written)
            if n < 0 {
                if errno == EINTR { continue }
                fputs("ERROR: stdout write failed: \(String(cString: strerror(errno)))\n", stderr)
                exit(1)
            }
            if n == 0 { break }
            written += n
        }
    }
}

private func writeBinaryOutput(data: Data, outputPath: String?, label: String, metadata: [String: Any], jsonOutput: Bool) throws {
    if let outputPath {
        let expanded = (outputPath as NSString).expandingTildeInPath
        try data.write(to: URL(fileURLWithPath: expanded), options: .atomic)
        if jsonOutput {
            var meta = metadata
            meta["output_path"] = expanded
            meta["bytes"] = data.count
            try printJSON(meta)
        } else {
            print("Saved \(label) (\(data.count) bytes) -> \(expanded)")
        }
    } else if Darwin.isatty(STDOUT_FILENO) == 0 {
        writeStdout(data)
    } else {
        throw GateError.usage("\(label) returned \(data.count) binary bytes; pass -o PATH or redirect stdout")
    }
}

private func splitCSV(_ raw: String) -> [String] {
    raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
}

private func parseDurationSeconds(_ s: String) -> Int? {
    let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !trimmed.isEmpty else { return nil }

    let multiplier: Int
    let numPart: Substring
    if let last = trimmed.last, last.isLetter {
        switch last {
        case "s": multiplier = 1
        case "m": multiplier = 60
        case "h": multiplier = 3600
        case "d": multiplier = 86400
        default: return nil
        }
        numPart = trimmed.dropLast()
    } else {
        multiplier = 1
        numPart = trimmed[...]
    }

    guard !numPart.isEmpty,
          numPart.allSatisfy({ $0.isASCII && $0.isNumber }),
          let value = Int(numPart),
          value > 0 else {
        return nil
    }
    let (seconds, overflow) = value.multipliedReportingOverflow(by: multiplier)
    guard !overflow, seconds > 0 else { return nil }
    return seconds
}

private func prettyJSONString(_ obj: Any) -> String {
    guard JSONSerialization.isValidJSONObject(obj),
          let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
          let text = String(data: data, encoding: .utf8) else {
        return "{}"
    }
    return text
}

private func resolvedCLICommand() -> String {
    let arg0 = CommandLine.arguments.first ?? "macgate"
    if arg0.hasPrefix("/") {
        return arg0
    }
    return "macgate"
}

private func runCLI() throws -> Int32 {
    let rawArgs = Array(CommandLine.arguments.dropFirst())
    let opts = try parseGlobalOptions(rawArgs)

    if opts.showHelp || opts.args.isEmpty {
        printUsage()
        return opts.showHelp ? 0 : 2
    }

    let args = opts.args
    let cmd = args[0]

    if cmd == "help" {
        printUsage()
        return 0
    }

    if cmd == "nodes" {
        let tokenHint = opts.noToken ? nil : opts.token
        let nodes = SocketClient.discoverNodes(configToken: tokenHint)
        if opts.jsonOutput {
            try printJSON(nodes.map { $0.toDictionary() })
        } else if nodes.isEmpty {
            print("No MacGate nodes discovered.")
        } else {
            let nameW = max(4, nodes.map { $0.name.count }.max() ?? 4)
            let transW = 9
            let stateW = 7
            let pad: (String, Int) -> String = { s, w in
                s.count >= w ? s : s + String(repeating: " ", count: w - s.count)
            }
            print("\(pad("NODE", nameW))  \(pad("STATE", stateW))  \(pad("TRANSPORT", transW))  ENDPOINT")
            for node in nodes {
                let state = node.online ? "online" : "offline"
                print("\(pad(node.name, nameW))  \(pad(state, stateW))  \(pad(node.transport, transW))  \(node.endpoint)")
                var details: [String] = []
                if let hostName = node.hostName { details.append("host=\(hostName)") }
                if let version = node.version { details.append("v\(version)") }
                if let perms = node.permissions, !perms.isEmpty {
                    let granted = perms.keys.sorted().filter { perms[$0] == "granted" }
                    details.append("granted=[\(granted.joined(separator: ","))]")
                }
                if let err = node.error { details.append("note=\(err)") }
                if !details.isEmpty {
                    print("  \(details.joined(separator: "  "))")
                }
            }
        }
        return 0
    }

    let config = GateClientConfig.resolve(
        socketOverride: opts.socketPath,
        urlOverride: opts.url,
        hostOverride: opts.host,
        tokenOverride: opts.token,
        noToken: opts.noToken
    )

    if cmd == "mcp" {
        let server = MCPServer(config: config)
        return server.run()
    }

    let client = SocketClient(config: config)
    defer { client.close() }

    switch cmd {
    case "status":
        let reply = try client.request(op: "status")
        if opts.jsonOutput {
            try printJSON(reply.result)
        } else {
            let caller = reply.result["caller"] as? [String: Any] ?? [:]
            let perms = reply.result["permissions"] as? [String: Any] ?? [:]
            let paused = (reply.result["paused"] as? Bool) ?? (reply.result["is_paused"] as? Bool) ?? false
            print("MacGate status: \(paused ? "PAUSED" : "running") (\(config.endpoint))")
            if let hostName = reply.result["host_name"] as? String, !hostName.isEmpty {
                print("  host:   \(hostName)")
            }
            print("  caller: auth=\(caller["auth_method"] ?? "?") pid=\(caller["pid"] ?? "?") team=\(caller["team_id"] ?? "none")")
            if let tokenName = caller["token_name"] as? String, !tokenName.isEmpty {
                print("  token:  \(tokenName)")
            }
            if let scopes = caller["granted_scopes"] as? [String], !scopes.isEmpty {
                print("  scopes: \(scopes.joined(separator: ", "))")
            }
            print("  permissions:")
            for key in perms.keys.sorted() {
                print("    \(key): \(perms[key] ?? "?")")
            }
        }
        return 0

    case "camera":
        guard args.count >= 2 else { throw GateError.usage("Usage: macgate camera <list|snap|stream>") }
        switch args[1] {
        case "list":
            let reply = try client.request(op: "camera.list")
            if opts.jsonOutput {
                try printJSON(reply.rawResult)
            } else {
                let devices = (reply.rawResult as? [[String: Any]]) ?? (reply.result["devices"] as? [[String: Any]]) ?? []
                for dev in devices {
                    print("\(dev["name"] ?? "?")  id=\(dev["id"] ?? "?")  position=\(dev["position"] ?? "?")")
                }
            }
            return 0

        case "snap":
            var outputPath: String?
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "-o", "--output":
                    i += 1; guard i < args.count else { throw GateError.usage("-o requires a path") }
                    outputPath = args[i]
                case "--device":
                    i += 1; guard i < args.count else { throw GateError.usage("--device requires an ID") }
                    params["device_id"] = args[i]
                case "--quality":
                    i += 1; guard i < args.count, let q = Double(args[i]) else { throw GateError.usage("--quality requires a number") }
                    params["quality"] = q
                default:
                    throw GateError.usage("Unknown camera snap argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "camera.snap", params: params)
            try writeBinaryOutput(data: reply.binary, outputPath: outputPath, label: "camera JPEG", metadata: reply.result, jsonOutput: opts.jsonOutput)
            return 0

        case "stream":
            var seconds = 2.0
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--seconds":
                    i += 1; guard i < args.count, let s = Double(args[i]) else { throw GateError.usage("--seconds requires a number") }
                    seconds = s
                case "--fps":
                    i += 1; guard i < args.count, let f = Int(args[i]) else { throw GateError.usage("--fps requires an integer") }
                    params["fps"] = f
                case "--device":
                    i += 1; guard i < args.count else { throw GateError.usage("--device requires an ID") }
                    params["device_id"] = args[i]
                default:
                    throw GateError.usage("Unknown camera stream argument: \(args[i])")
                }
                i += 1
            }
            let summary = try client.stream(op: "camera.stream.start", params: params, seconds: seconds)
            if opts.jsonOutput {
                try printJSON(summary.toDictionary())
            } else {
                print(String(
                    format: "camera stream ok: %dx%d frames=%d (%.1f fps) nonzero=%d/%d capture_to_ready_us mean=%.0f p95=%.0f",
                    summary.width, summary.height, summary.frames, summary.fps,
                    summary.nonzeroFrames, summary.frames, summary.meanCaptureToReadyUs, summary.p95CaptureToReadyUs
                ))
            }
            return 0

        default:
            throw GateError.usage("Unknown camera subcommand: \(args[1])")
        }

    case "screen":
        guard args.count >= 2 else { throw GateError.usage("Usage: macgate screen <displays|snap|stream>") }
        switch args[1] {
        case "displays":
            let reply = try client.request(op: "screen.displays")
            if opts.jsonOutput {
                try printJSON(reply.result)
            } else {
                let displays = (reply.result["displays"] as? [[String: Any]]) ?? []
                let windows = (reply.result["windows"] as? [[String: Any]]) ?? []
                print("Displays (\(displays.count)):")
                for d in displays {
                    print("  display_id=\(d["display_id"] ?? "?")  \(d["width"] ?? "?")x\(d["height"] ?? "?")")
                }
                print("Windows (\(windows.count)):")
                for w in windows.prefix(20) {
                    print("  window_id=\(w["window_id"] ?? "?")  [\(w["app_name"] ?? "?")] \(w["title"] ?? "")")
                }
            }
            return 0

        case "snap":
            var outputPath: String?
            var params: [String: Any] = ["format": "png"]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "-o", "--output":
                    i += 1; guard i < args.count else { throw GateError.usage("-o requires a path") }
                    outputPath = args[i]
                case "--display":
                    i += 1; guard i < args.count, let id = Int(args[i]) else { throw GateError.usage("--display requires an integer ID") }
                    params["display_id"] = id
                case "--window":
                    i += 1; guard i < args.count, let id = Int(args[i]) else { throw GateError.usage("--window requires an integer ID") }
                    params["window_id"] = id
                case "--format":
                    i += 1; guard i < args.count else { throw GateError.usage("--format requires png or jpeg") }
                    params["format"] = args[i].lowercased()
                case "--quality":
                    i += 1; guard i < args.count, let q = Double(args[i]) else { throw GateError.usage("--quality requires a number") }
                    params["quality"] = q
                default:
                    throw GateError.usage("Unknown screen snap argument: \(args[i])")
                }
                i += 1
            }
            let fmt = (params["format"] as? String ?? "png").uppercased()
            let reply = try client.request(op: "screen.snap", params: params)
            try writeBinaryOutput(data: reply.binary, outputPath: outputPath, label: "screen \(fmt)", metadata: reply.result, jsonOutput: opts.jsonOutput)
            return 0

        case "stream":
            var seconds = 2.0
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--seconds":
                    i += 1; guard i < args.count, let s = Double(args[i]) else { throw GateError.usage("--seconds requires a number") }
                    seconds = s
                case "--fps":
                    i += 1; guard i < args.count, let f = Int(args[i]) else { throw GateError.usage("--fps requires an integer") }
                    params["fps"] = f
                case "--display":
                    i += 1; guard i < args.count, let id = Int(args[i]) else { throw GateError.usage("--display requires an integer ID") }
                    params["display_id"] = id
                default:
                    throw GateError.usage("Unknown screen stream argument: \(args[i])")
                }
                i += 1
            }
            let summary = try client.stream(op: "screen.stream.start", params: params, seconds: seconds)
            if opts.jsonOutput {
                try printJSON(summary.toDictionary())
            } else {
                print(String(
                    format: "screen stream ok: %dx%d frames=%d (%.1f fps) nonzero=%d/%d capture_to_ready_us mean=%.0f p95=%.0f",
                    summary.width, summary.height, summary.frames, summary.fps,
                    summary.nonzeroFrames, summary.frames, summary.meanCaptureToReadyUs, summary.p95CaptureToReadyUs
                ))
            }
            return 0

        default:
            throw GateError.usage("Unknown screen subcommand: \(args[1])")
        }

    case "audio":
        guard args.count >= 2 else { throw GateError.usage("Usage: macgate audio <devices|record>") }
        switch args[1] {
        case "devices":
            let reply = try client.request(op: "audio.devices")
            if opts.jsonOutput {
                try printJSON(reply.rawResult)
            } else {
                let devices = (reply.rawResult as? [[String: Any]]) ?? (reply.result["devices"] as? [[String: Any]]) ?? []
                for dev in devices {
                    print("\(dev["name"] ?? "?")  id=\(dev["id"] ?? "?")")
                }
            }
            return 0

        case "record":
            var outputPath: String?
            var seconds = 3.0
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "-o", "--output":
                    i += 1; guard i < args.count else { throw GateError.usage("-o requires a path") }
                    outputPath = args[i]
                case "--source":
                    i += 1; guard i < args.count else { throw GateError.usage("--source requires mic or system") }
                    params["source"] = args[i].lowercased()
                case "--seconds":
                    i += 1; guard i < args.count, let s = Double(args[i]) else { throw GateError.usage("--seconds requires a number") }
                    seconds = s
                    params["seconds"] = s
                case "--sample-rate":
                    i += 1; guard i < args.count, let sr = Int(args[i]) else { throw GateError.usage("--sample-rate requires an integer") }
                    params["sample_rate"] = sr
                default:
                    throw GateError.usage("Unknown audio record argument: \(args[i])")
                }
                i += 1
            }
            let clampedSecs = min(max(0.0, seconds.isFinite ? seconds : 3.0), 60.0)
            client.setTimeout(seconds: min(180.0, max(30.0, clampedSecs + 45.0)))
            let reply = try client.request(op: "audio.record", params: params)
            try writeBinaryOutput(data: reply.binary, outputPath: outputPath, label: "audio WAV", metadata: reply.result, jsonOutput: opts.jsonOutput)
            return 0

        default:
            throw GateError.usage("Unknown audio subcommand: \(args[1])")
        }

    case "ax":
        guard args.count >= 2 else { throw GateError.usage("Usage: macgate ax <focused|windows|click|type|hotkey|action>") }
        switch args[1] {
        case "focused":
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--max-depth":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--max-depth requires an integer") }
                    params["max_depth"] = v
                case "--max-nodes":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--max-nodes requires an integer") }
                    params["max_nodes"] = v
                default:
                    throw GateError.usage("Unknown ax focused argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "ax.focused", params: params)
            try printJSON(reply.result)
            return 0

        case "windows":
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--max-apps":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--max-apps requires an integer") }
                    params["max_apps"] = v
                default:
                    throw GateError.usage("Unknown ax windows argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "ax.windows", params: params)
            try printJSON(reply.rawResult)
            return 0

        case "click":
            var x: Double?
            var y: Double?
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--x":
                    i += 1; guard i < args.count, let v = Double(args[i]) else { throw GateError.usage("--x requires a number") }
                    x = v
                case "--y":
                    i += 1; guard i < args.count, let v = Double(args[i]) else { throw GateError.usage("--y requires a number") }
                    y = v
                case "--button":
                    i += 1; guard i < args.count else { throw GateError.usage("--button requires left, right, or center") }
                    params["button"] = args[i]
                case "--clicks":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--clicks requires an integer") }
                    params["clicks"] = v
                default:
                    throw GateError.usage("Unknown ax click argument: \(args[i])")
                }
                i += 1
            }
            guard let xVal = x, let yVal = y else {
                throw GateError.usage("Usage: macgate ax click --x X --y Y [--button left|right|center] [--clicks N]")
            }
            params["x"] = xVal
            params["y"] = yVal
            let reply = try client.request(op: "ax.click", params: params)
            try printJSON(reply.result)
            return 0

        case "type":
            guard args.count >= 3 else { throw GateError.usage("Usage: macgate ax type <text> [--delay-ms N]") }
            let text = args[2]
            var params: [String: Any] = ["text": text]
            var i = 3
            while i < args.count {
                switch args[i] {
                case "--delay-ms":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--delay-ms requires an integer") }
                    params["delay_ms"] = v
                default:
                    throw GateError.usage("Unknown ax type argument: \(args[i])")
                }
                i += 1
            }
            let delayMs = (params["delay_ms"] as? Int) ?? 4
            let needed = min(180.0, Double(text.count) * (Double(max(0, delayMs)) + 5.0) / 1000.0 + 45.0)
            client.setTimeout(seconds: max(config.timeoutSeconds, needed))
            let reply = try client.request(op: "ax.type", params: params)
            try printJSON(reply.result)
            return 0

        case "hotkey":
            guard args.count >= 3 else { throw GateError.usage("Usage: macgate ax hotkey <key> [--mod cmd]... [--modifiers cmd,shift]") }
            let key = args[2]
            var mods: [String] = []
            var i = 3
            while i < args.count {
                switch args[i] {
                case "--mod":
                    i += 1; guard i < args.count else { throw GateError.usage("--mod requires a modifier") }
                    mods.append(args[i])
                case "--modifiers":
                    i += 1; guard i < args.count else { throw GateError.usage("--modifiers requires comma-separated modifiers") }
                    mods.append(contentsOf: splitCSV(args[i]))
                default:
                    throw GateError.usage("Unknown ax hotkey argument: \(args[i])")
                }
                i += 1
            }
            var params: [String: Any] = ["key": key]
            if !mods.isEmpty { params["modifiers"] = mods }
            let reply = try client.request(op: "ax.hotkey", params: params)
            try printJSON(reply.result)
            return 0

        case "action":
            guard args.count >= 3 else { throw GateError.usage("Usage: macgate ax action <raise|press> [--pid PID] [--window-title T] [--role R] [--title T]") }
            var params: [String: Any] = ["action": args[2]]
            var i = 3
            while i < args.count {
                switch args[i] {
                case "--pid":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--pid requires an integer") }
                    params["pid"] = v
                case "--window-title":
                    i += 1; guard i < args.count else { throw GateError.usage("--window-title requires a string") }
                    params["window_title"] = args[i]
                case "--role":
                    i += 1; guard i < args.count else { throw GateError.usage("--role requires a string") }
                    params["role"] = args[i]
                case "--title":
                    i += 1; guard i < args.count else { throw GateError.usage("--title requires a string") }
                    params["title"] = args[i]
                default:
                    throw GateError.usage("Unknown ax action argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "ax.action", params: params)
            try printJSON(reply.result)
            return 0

        default:
            throw GateError.usage("Unknown ax subcommand: \(args[1])")
        }

    case "automation":
        guard args.count >= 3, args[1] == "run" else {
            throw GateError.usage("Usage: macgate automation run <script> [--app APP] [--timeout N]")
        }
        var params: [String: Any] = ["script": args[2]]
        var timeoutS = 10.0
        var i = 3
        while i < args.count {
            switch args[i] {
            case "--app":
                i += 1; guard i < args.count else { throw GateError.usage("--app requires an app name") }
                params["target_app"] = args[i]
            case "--timeout":
                i += 1; guard i < args.count, let t = Double(args[i]) else { throw GateError.usage("--timeout requires a number") }
                timeoutS = t
                params["timeout_s"] = t
            default:
                throw GateError.usage("Unknown automation run argument: \(args[i])")
            }
            i += 1
        }
        let clampedTimeout = min(max(0.0, timeoutS.isFinite ? timeoutS : 10.0), 60.0)
        client.setTimeout(seconds: min(180.0, max(30.0, clampedTimeout + 40.0)))
        let reply = try client.request(op: "automation.run", params: params)
        if opts.jsonOutput {
            try printJSON(reply.result)
        } else {
            if let output = reply.result["output"] as? String {
                print(output)
            } else {
                try printJSON(reply.result)
            }
        }
        return 0

    case "files":
        guard args.count >= 3 else {
            throw GateError.usage("Usage: macgate files <list|open|read> <path> [options]")
        }
        let sub = args[1]
        let path = args[2]
        switch sub {
        case "list":
            var params: [String: Any] = ["path": path]
            var i = 3
            while i < args.count {
                switch args[i] {
                case "--limit":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--limit requires an integer") }
                    params["limit"] = v
                default:
                    throw GateError.usage("Unknown files list argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "files.list", params: params)
            if opts.jsonOutput {
                try printJSON(reply.result)
            } else {
                let entries = (reply.result["entries"] as? [[String: Any]]) ?? []
                for e in entries {
                    let isDir = (e["is_dir"] as? Bool) ?? false
                    let name = (e["name"] as? String) ?? "?"
                    let size = e["size"] ?? 0
                    let sizeStr = "\(size)"
                    let paddedSize = sizeStr.count < 10
                        ? String(repeating: " ", count: 10 - sizeStr.count) + sizeStr
                        : sizeStr
                    print("\(isDir ? "d" : "-")  \(paddedSize)  \(name)\(isDir ? "/" : "")")
                }
            }
            return 0

        case "open":
            var outputPath: String?
            var i = 3
            while i < args.count {
                switch args[i] {
                case "-o", "--output":
                    i += 1; guard i < args.count else { throw GateError.usage("-o requires a path") }
                    outputPath = args[i]
                default:
                    throw GateError.usage("Unknown files open argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "files.open", params: ["path": path, "mode": "r"], expectFD: true)
            guard let fd = reply.fd else {
                throw GateError.protocolError("No FD returned for files.open")
            }
            let data = try readAllFromFD(fd)
            if let outputPath {
                let expanded = (outputPath as NSString).expandingTildeInPath
                try data.write(to: URL(fileURLWithPath: expanded), options: .atomic)
                if opts.jsonOutput {
                    var meta = reply.result
                    meta["output_path"] = expanded
                    meta["bytes_read"] = data.count
                    try printJSON(meta)
                } else {
                    print("Read \(data.count) bytes via FD -> \(expanded)")
                }
            } else {
                writeStdout(data)
            }
            return 0

        case "read":
            var outputPath: String?
            var params: [String: Any] = ["path": path]
            var i = 3
            while i < args.count {
                switch args[i] {
                case "-o", "--output":
                    i += 1; guard i < args.count else { throw GateError.usage("-o requires a path") }
                    outputPath = args[i]
                case "--offset":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--offset requires an integer") }
                    params["offset"] = v
                case "--max-bytes":
                    i += 1; guard i < args.count, let v = Int(args[i]) else { throw GateError.usage("--max-bytes requires an integer") }
                    params["max_bytes"] = v
                default:
                    throw GateError.usage("Unknown files read argument: \(args[i])")
                }
                i += 1
            }
            let reply = try client.request(op: "files.read", params: params)
            if let outputPath {
                let expanded = (outputPath as NSString).expandingTildeInPath
                try reply.binary.write(to: URL(fileURLWithPath: expanded), options: .atomic)
                if opts.jsonOutput {
                    var meta = reply.result
                    meta["output_path"] = expanded
                    meta["bytes_read"] = reply.binary.count
                    try printJSON(meta)
                } else {
                    print("Read \(reply.binary.count) bytes -> \(expanded)")
                }
            } else {
                writeStdout(reply.binary)
            }
            return 0

        default:
            throw GateError.usage("Unknown files subcommand: \(sub)")
        }

    case "tokens":
        guard args.count >= 2 else { throw GateError.usage("Usage: macgate tokens <list|create|revoke>") }
        switch args[1] {
        case "list":
            let reply = try client.request(op: "tokens.list")
            if opts.jsonOutput {
                try printJSON(reply.result)
            } else {
                let tokens = (reply.result["tokens"] as? [[String: Any]]) ?? []
                if tokens.isEmpty {
                    print("No scoped tokens configured.")
                } else {
                    for t in tokens {
                        let scopes = (t["scopes"] as? [String])?.joined(separator: ",") ?? ""
                        let paths = (t["allowed_paths"] as? [String])?.joined(separator: ",") ?? "*"
                        var parts = [
                            "\(t["name"] ?? "?")",
                            "id=\(t["id"] ?? "?")",
                            "scopes=[\(scopes)]",
                            "paths=[\(paths)]"
                        ]
                        if let apps = t["allowed_apps"] as? [String], !apps.isEmpty {
                            parts.append("apps=[\(apps.joined(separator: ","))]")
                        }
                        if let approval = t["require_approval_scopes"] as? [String], !approval.isEmpty {
                            parts.append("approval=[\(approval.joined(separator: ","))]")
                        }
                        let used = (t["uses_count"] as? NSNumber)?.intValue ?? 0
                        if let maxUses = (t["max_uses"] as? NSNumber)?.intValue {
                            parts.append("uses=\(used)/\(maxUses)")
                        } else if used > 0 {
                            parts.append("uses=\(used)/inf")
                        }
                        if let expiresAt = t["expires_at"] as? String, !expiresAt.isEmpty {
                            parts.append("expires_at=\(expiresAt)")
                        }
                        if (t["revoked"] as? Bool) == true {
                            parts.append("REVOKED")
                        }
                        print(parts.joined(separator: "  "))
                    }
                }
            }
            return 0

        case "create":
            var name: String?
            var scopes: [String] = []
            var allowedPaths: [String]?
            var allowedApps: [String]?
            var requireApproval: [String]?
            var ttlSeconds: Int?
            var maxUses: Int?
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--name":
                    i += 1; guard i < args.count else { throw GateError.usage("--name requires a value") }
                    name = args[i]
                case "--scopes":
                    i += 1; guard i < args.count else { throw GateError.usage("--scopes requires comma-separated scopes") }
                    scopes = splitCSV(args[i])
                case "--paths":
                    i += 1; guard i < args.count else { throw GateError.usage("--paths requires comma-separated paths") }
                    allowedPaths = splitCSV(args[i])
                case "--apps":
                    i += 1; guard i < args.count else { throw GateError.usage("--apps requires comma-separated app bundle IDs or names") }
                    allowedApps = splitCSV(args[i])
                case "--require-approval":
                    i += 1; guard i < args.count else { throw GateError.usage("--require-approval requires comma-separated scopes") }
                    requireApproval = splitCSV(args[i])
                case "--ttl":
                    i += 1; guard i < args.count else { throw GateError.usage("--ttl requires a duration (e.g. 300, 15m, 2h, 1d)") }
                    guard let secs = parseDurationSeconds(args[i]) else {
                        throw GateError.usage("Invalid --ttl duration '\(args[i])' (expected positive integer with optional s/m/h/d suffix)")
                    }
                    ttlSeconds = secs
                case "--uses":
                    i += 1; guard i < args.count, let u = Int(args[i]), u > 0 else {
                        throw GateError.usage("--uses requires a positive integer")
                    }
                    maxUses = u
                default:
                    throw GateError.usage("Unknown tokens create argument: \(args[i])")
                }
                i += 1
            }
            guard let name, !name.isEmpty, !scopes.isEmpty else {
                throw GateError.usage("Usage: macgate tokens create --name NAME --scopes s1,s2 [--paths p1,p2] [--apps a1,a2] [--ttl DUR] [--uses N] [--require-approval s1,s2]")
            }
            var params: [String: Any] = ["name": name, "scopes": scopes]
            if let allowedPaths { params["allowed_paths"] = allowedPaths }
            if let allowedApps { params["allowed_apps"] = allowedApps }
            if let requireApproval { params["require_approval"] = requireApproval }
            if let ttlSeconds { params["ttl_seconds"] = ttlSeconds }
            if let maxUses { params["max_uses"] = maxUses }
            let reply = try client.request(op: "tokens.create", params: params)
            if opts.jsonOutput {
                try printJSON(reply.result)
            } else {
                print(reply.result["token"] ?? "")
            }
            return 0

        case "revoke":
            var params: [String: Any] = [:]
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--name":
                    i += 1; guard i < args.count else { throw GateError.usage("--name requires a value") }
                    params["name"] = args[i]
                case "--id":
                    i += 1; guard i < args.count else { throw GateError.usage("--id requires a value") }
                    params["id"] = args[i]
                default:
                    throw GateError.usage("Unknown tokens revoke argument: \(args[i])")
                }
                i += 1
            }
            guard !params.isEmpty else {
                throw GateError.usage("Usage: macgate tokens revoke --name NAME | --id ID")
            }
            let reply = try client.request(op: "tokens.revoke", params: params)
            if opts.jsonOutput {
                try printJSON(reply.result)
            } else {
                print("Revoked \(reply.result["revoked_count"] ?? 0) token(s).")
            }
            return 0

        default:
            throw GateError.usage("Unknown tokens subcommand: \(args[1])")
        }

    case "audit":
        var params: [String: Any] = [:]
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--limit":
                i += 1
                guard i < args.count, let n = Int(args[i]), n >= 1, n <= 500 else {
                    throw GateError.usage("--limit requires an integer between 1 and 500")
                }
                params["limit"] = n
            default:
                throw GateError.usage("Unknown audit argument: \(args[i])")
            }
            i += 1
        }
        let reply = try client.request(op: "audit.tail", params: params)
        if opts.jsonOutput {
            try printJSON(reply.result)
        } else {
            let entries = (reply.result["entries"] as? [[String: Any]]) ?? []
            if let auditPath = reply.result["path"] as? String {
                print("Audit log: \(auditPath) (\(entries.count) entr\(entries.count == 1 ? "y" : "ies"))")
            }
            if entries.isEmpty {
                print("No audit receipts recorded.")
            } else {
                let pad: (String, Int) -> String = { s, w in
                    s.count >= w ? s : s + String(repeating: " ", count: w - s.count)
                }
                print("\(pad("TIMESTAMP", 20))  \(pad("OK", 4))  \(pad("OP", 20))  \(pad("CALLER", 18))  \(pad("TOKEN", 16))  \(pad("MS", 7))  DETAIL")
                for e in entries {
                    let rawTS = (e["ts"] as? String) ?? ""
                    let ts = rawTS.count > 19 ? String(rawTS.prefix(19)).replacingOccurrences(of: "T", with: " ") : rawTS
                    let ok = (e["ok"] as? Bool) == true ? "ok" : "ERR"
                    let op = (e["op"] as? String) ?? "?"
                    let proc = (e["caller_process"] as? String) ?? "?"
                    let pid = (e["caller_pid"] as? NSNumber)?.intValue
                    let callerLabel = pid.map { "\(proc)(\($0))" } ?? proc
                    let tok = (e["token_name"] as? String) ?? (e["auth_method"] as? String) ?? "-"
                    let durMs = (e["duration_ms"] as? NSNumber)?.doubleValue ?? 0.0
                    let durStr = String(format: "%.1f", durMs)
                    let errCode = (e["error_code"] as? String) ?? ""
                    let target = (e["target"] as? String) ?? ""
                    let detail = errCode.isEmpty ? target : (target.isEmpty ? errCode : "\(errCode) (\(target))")
                    print("\(pad(ts, 20))  \(pad(ok, 4))  \(pad(op, 20))  \(pad(callerLabel, 18))  \(pad(tok, 16))  \(pad(durStr, 7))  \(detail)")
                }
            }
        }
        return 0

    case "pick":
        guard args.count >= 2, args[1] == "file" else {
            throw GateError.usage("Usage: macgate pick file [--prompt TEXT] [--multiple] [--dirs] [--open-fd -o PATH]")
        }
        var params: [String: Any] = [:]
        var openFD = false
        var outputPath: String?
        var i = 2
        while i < args.count {
            switch args[i] {
            case "--prompt":
                i += 1
                guard i < args.count else { throw GateError.usage("--prompt requires text") }
                params["prompt"] = args[i]
            case "--multiple":
                params["allow_multiple"] = true
            case "--dirs":
                params["can_choose_directories"] = true
            case "--open-fd":
                openFD = true
                params["open_fd"] = true
            case "-o", "--output":
                i += 1
                guard i < args.count else { throw GateError.usage("-o requires a path") }
                outputPath = args[i]
            default:
                throw GateError.usage("Unknown pick file argument: \(args[i])")
            }
            i += 1
        }
        if outputPath != nil && !openFD {
            throw GateError.usage("-o requires --open-fd for 'macgate pick file'")
        }
        if openFD && config.isHTTPS {
            throw GateError.usage("--open-fd requires a local Unix socket connection")
        }
        client.setTimeout(seconds: max(config.timeoutSeconds, 120.0))
        let reply = try client.request(op: "pick.file", params: params, expectFD: false)
        let cancelled = (reply.result["cancelled"] as? Bool) ?? false
        let paths = (reply.result["paths"] as? [String]) ?? []
        if openFD && !cancelled && paths.count == 1 {
            guard let fd = reply.fd else {
                throw GateError.protocolError("Server did not return a file descriptor for picked file")
            }
            let data = try readAllFromFD(fd)
            if let outputPath {
                let expanded = (outputPath as NSString).expandingTildeInPath
                try data.write(to: URL(fileURLWithPath: expanded), options: .atomic)
                if opts.jsonOutput {
                    var meta = reply.result
                    meta["output_path"] = expanded
                    meta["bytes_read"] = data.count
                    try printJSON(meta)
                } else {
                    print("Read \(data.count) bytes via picked FD -> \(expanded)")
                }
            } else {
                writeStdout(data)
            }
            return 0
        }
        if let fd = reply.fd {
            Darwin.close(fd)
        }
        if opts.jsonOutput {
            try printJSON(reply.result)
        } else if cancelled {
            print("Cancelled.")
        } else {
            for p in paths {
                print(p)
            }
        }
        return 0

    case "init":
        var checkMode = false
        var tailscalePort = 9443
        var remoteName: String?
        var scopes: [String]?
        var ttlSeconds: Int?
        var allowedApps: [String]?
        var printMCP = false
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--check":
                checkMode = true
            case "--tailscale-port":
                i += 1
                guard i < args.count, let p = Int(args[i]), p >= 1, p <= 65535 else {
                    throw GateError.usage("--tailscale-port requires a port between 1 and 65535")
                }
                tailscalePort = p
            case "--remote-name":
                i += 1
                guard i < args.count, !args[i].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw GateError.usage("--remote-name requires a token/node name")
                }
                remoteName = args[i].trimmingCharacters(in: .whitespacesAndNewlines)
            case "--scopes":
                i += 1
                guard i < args.count else { throw GateError.usage("--scopes requires comma-separated scopes") }
                let parsed = splitCSV(args[i])
                guard !parsed.isEmpty else { throw GateError.usage("--scopes cannot be empty") }
                scopes = parsed
            case "--ttl":
                i += 1
                guard i < args.count, let secs = parseDurationSeconds(args[i]) else {
                    throw GateError.usage("--ttl requires a positive duration (e.g. 15m, 1h, 300s)")
                }
                ttlSeconds = secs
            case "--apps":
                i += 1
                guard i < args.count else { throw GateError.usage("--apps requires comma-separated app bundle IDs or names") }
                allowedApps = splitCSV(args[i])
            case "--print-mcp":
                printMCP = true
            default:
                throw GateError.usage("Unknown init argument: \(args[i])")
            }
            i += 1
        }

        if checkMode && (remoteName != nil || scopes != nil || ttlSeconds != nil || allowedApps != nil) {
            throw GateError.usage("--check is read-only and cannot be combined with --remote-name, --scopes, --ttl, or --apps")
        }

        let statusReply: GateReply
        do {
            client.setTimeout(seconds: 5.0)
            statusReply = try client.request(op: "status")
        } catch {
            if opts.jsonOutput {
                try printJSON([
                    "ok": false,
                    "endpoint": config.endpoint,
                    "error": "\(error)"
                ])
            } else {
                fputs("FAIL: MacGate.app unreachable at \(config.endpoint)\n", stderr)
                fputs("  error: \(error)\n", stderr)
                fputs("  hint:  Launch /Applications/MacGate.app and re-run 'macgate init --check'.\n", stderr)
            }
            return 1
        }

        let st = statusReply.result
        let hostName = (st["host_name"] as? String) ?? "Mac"
        let version = (st["version"] as? String) ?? "unknown"
        let paused = (st["paused"] as? Bool) ?? (st["is_paused"] as? Bool) ?? false
        let loginItem = (st["login_item"] as? String) ?? "unknown"
        let perms = (st["permissions"] as? [String: Any]) ?? [:]
        let bridge = (st["http_bridge"] as? [String: Any]) ?? [:]
        let bridgeEnabled = (bridge["enabled"] as? Bool) ?? false
        let bridgePort = (bridge["port"] as? NSNumber)?.intValue ?? 7337
        let tailscaleURL = (bridge["tailscale_url"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let activeTSURL = (tailscaleURL?.isEmpty == false) ? tailscaleURL! : nil
        let tailscaleCmd = "tailscale serve --bg --https=\(tailscalePort) http://127.0.0.1:\(bridgePort)"

        let localMCPConfig: [String: Any] = [
            "mcpServers": [
                "macgate": [
                    "command": resolvedCLICommand(),
                    "args": ["mcp"]
                ]
            ]
        ]

        if let remoteName {
            let effScopes = scopes ?? ["screen:snap", "ax:read"]
            var createParams: [String: Any] = [
                "name": remoteName,
                "scopes": effScopes
            ]
            if let ttlSeconds { createParams["ttl_seconds"] = ttlSeconds }
            if let allowedApps, !allowedApps.isEmpty { createParams["allowed_apps"] = allowedApps }

            let created = try client.request(op: "tokens.create", params: createParams)
            let token = (created.result["token"] as? String) ?? ""
            let info = created.result["info"] ?? [String: Any]()
            let nodeURL = activeTSURL ?? "https://<your-mac>.ts.net:\(tailscalePort)"
            let clientJSON: [String: Any] = [
                "default_node": remoteName,
                "nodes": [
                    remoteName: [
                        "url": nodeURL,
                        "token": token
                    ]
                ]
            ]
            let remoteMCPConfig: [String: Any] = [
                "mcpServers": [
                    "macgate": [
                        "command": "macgate",
                        "args": ["mcp", "--url", nodeURL],
                        "env": [
                            "MAC_GATE_TOKEN": token
                        ]
                    ]
                ]
            ]

            if opts.jsonOutput {
                var out: [String: Any] = [
                    "ok": true,
                    "host_name": hostName,
                    "remote_name": remoteName,
                    "token": token,
                    "info": info,
                    "tailscale_url": activeTSURL as Any? ?? NSNull(),
                    "tailscale_serve_command": tailscaleCmd,
                    "client_config": clientJSON,
                    "mcp_config": remoteMCPConfig
                ]
                if printMCP {
                    out["local_mcp_config"] = localMCPConfig
                }
                try printJSON(out)
            } else {
                print("Minted scoped token '\(remoteName)' (scopes: \(effScopes.joined(separator: ", ")))")
                if let activeTSURL {
                    print("Tailscale Serve URL: \(activeTSURL)")
                } else {
                    print("Tailscale Serve URL: not detected yet")
                    print("Enable with: \(tailscaleCmd)")
                }
                print("\n~/.config/mac-gate/client.json (chmod 600):")
                print(prettyJSONString(clientJSON))
                print("\nRemote MCP server config:")
                print(prettyJSONString(remoteMCPConfig))
            }
            return 0
        }

        if opts.jsonOutput {
            var out: [String: Any] = [
                "ok": true,
                "host_name": hostName,
                "version": version,
                "paused": paused,
                "login_item": loginItem,
                "endpoint": config.endpoint,
                "permissions": perms,
                "http_bridge": [
                    "enabled": bridgeEnabled,
                    "port": bridgePort,
                    "tailscale_url": activeTSURL as Any? ?? NSNull()
                ],
                "tailscale_serve_command": tailscaleCmd,
                "mcp_config": localMCPConfig
            ]
            if checkMode {
                out["check"] = true
            }
            try printJSON(out)
            return 0
        }

        print("MacGate doctor (\(hostName), v\(version))")
        print("  status:     \(paused ? "PAUSED" : "ok") (\(config.endpoint))")
        print("  login item: \(loginItem)")
        print("  permissions:")
        let orderedPerms = ["camera", "microphone", "screen_recording", "accessibility", "full_disk_access"]
        var shown = Set<String>()
        for key in orderedPerms {
            if let val = perms[key] as? String {
                let mark = val == "granted" ? "ok  " : "warn"
                print("    [\(mark)] \(key): \(val)")
                shown.insert(key)
            }
        }
        for key in perms.keys.sorted() where !shown.contains(key) {
            let val = (perms[key] as? String) ?? "?"
            let mark = val == "granted" ? "ok  " : "warn"
            print("    [\(mark)] \(key): \(val)")
        }
        print("  http bridge: \(bridgeEnabled ? "enabled" : "disabled") (127.0.0.1:\(bridgePort))")
        if let activeTSURL {
            print("  tailscale:   \(activeTSURL)")
        } else {
            print("  tailscale:   not active")
            print("    enable:    \(tailscaleCmd)")
        }
        if checkMode || printMCP || remoteName == nil {
            print("\nMCP config (local stdio):")
            print(prettyJSONString(localMCPConfig))
        }
        return 0

    default:
        throw GateError.usage("Unknown command: \(cmd). Run 'macgate --help' for usage.")
    }
}

do {
    let code = try runCLI()
    exit(code)
} catch GateError.usage(let msg) {
    fputs("ERROR: \(msg)\n", stderr)
    exit(2)
} catch {
    fputs("ERROR: \(error)\n", stderr)
    exit(1)
}
