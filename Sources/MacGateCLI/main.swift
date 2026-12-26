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
      tokens create --name NAME --scopes s1,s2 [--paths p1,p2]
      tokens revoke [--name NAME | --id ID]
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
            client.setTimeout(seconds: max(30.0, seconds + 15.0))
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
        client.setTimeout(seconds: max(30.0, timeoutS + 10.0))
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
                        print("\(t["name"] ?? "?")  id=\(t["id"] ?? "?")  scopes=[\(scopes)]  paths=[\(paths)]")
                    }
                }
            }
            return 0

        case "create":
            var name: String?
            var scopes: [String] = []
            var allowedPaths: [String]?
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
                default:
                    throw GateError.usage("Unknown tokens create argument: \(args[i])")
                }
                i += 1
            }
            guard let name, !name.isEmpty, !scopes.isEmpty else {
                throw GateError.usage("Usage: macgate tokens create --name NAME --scopes s1,s2 [--paths p1,p2]")
            }
            var params: [String: Any] = ["name": name, "scopes": scopes]
            if let allowedPaths { params["allowed_paths"] = allowedPaths }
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
