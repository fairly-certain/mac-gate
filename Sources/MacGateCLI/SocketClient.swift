import Darwin
import Foundation

// Standalone POSIX AF_UNIX + Tailscale HTTPS client with zero dependency on MacGateCore.
// Matches PROTOCOL.md framing, Darwin 32-bit cmsg SCM_RIGHTS alignment, shm ring layout,
// and Phase 3 HTTP / Tailscale Serve bridge.

let defaultAppSupportURL: URL = {
    let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
    return base.appendingPathComponent("mac-gate", isDirectory: true)
}()

let defaultClientConfigURL: URL = {
    FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".config/mac-gate/client.json")
}()

private let defaultTailscaleHTTPSPort = 9443
private let maxJSONResponseBytes = 4 * 1024 * 1024
private let maxBinaryResponseBytes = 64 * 1024 * 1024

@inline(__always)
private func darwinAlign32(_ n: Int) -> Int {
    (n + 3) & ~3
}

@inline(__always)
private func cmsgSpace(_ dataLen: Int) -> Int {
    darwinAlign32(MemoryLayout<cmsghdr>.size) + darwinAlign32(dataLen)
}

private func nonEmpty(_ value: String?) -> String? {
    guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
          !trimmed.isEmpty else {
        return nil
    }
    return trimmed
}

private func normalizeBaseURL(_ raw: String) -> String {
    var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    while trimmed.hasSuffix("/") {
        trimmed.removeLast()
    }
    return trimmed
}

private final class LockedValue<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) {
        self.value = value
    }

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }

    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private final class LockedList<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [T] = []

    func append(_ item: T) {
        lock.lock()
        items.append(item)
        lock.unlock()
    }

    func snapshot() -> [T] {
        lock.lock()
        defer { lock.unlock() }
        return items
    }
}

enum GateError: Error, CustomStringConvertible {
    case syscall(String, Int32)
    case protocolError(String)
    case rpc(code: String, message: String)
    case usage(String)

    var description: String {
        switch self {
        case .syscall(let fn, let err):
            return "\(fn) failed: \(String(cString: strerror(err))) (errno=\(err))"
        case .protocolError(let msg):
            return "Protocol error: \(msg)"
        case .rpc(let code, let msg):
            return "RPC error [\(code)]: \(msg)"
        case .usage(let msg):
            return msg
        }
    }
}

struct ClientNodeConfig: Codable, Sendable {
    var url: String?
    var socket: String?
    var token: String?
}

struct ClientConfigFile: Codable, Sendable {
    var default_node: String?
    var nodes: [String: ClientNodeConfig]?
    var url: String?
    var socket: String?
    var token: String?

    static func load(from fileURL: URL = defaultClientConfigURL) -> ClientConfigFile? {
        guard let data = try? Data(contentsOf: fileURL), !data.isEmpty else {
            return nil
        }
        return try? JSONDecoder().decode(ClientConfigFile.self, from: data)
    }

    func node(named name: String) -> (name: String, config: ClientNodeConfig)? {
        guard let nodes else { return nil }
        if let exact = nodes[name] {
            return (name, exact)
        }
        let lower = name.lowercased()
        for (key, value) in nodes where key.lowercased() == lower {
            return (key, value)
        }
        return nil
    }

    func defaultNode() -> ClientNodeConfig? {
        if let defName = nonEmpty(default_node), let entry = node(named: defName) {
            return entry.config
        }
        if nonEmpty(url) != nil || nonEmpty(socket) != nil {
            return ClientNodeConfig(url: url, socket: socket, token: token)
        }
        return nil
    }

    func tokenMatching(url targetURL: String) -> String? {
        let targetNorm = normalizeBaseURL(targetURL).lowercased()
        if let nodes {
            for entry in nodes.values {
                if let entryURL = nonEmpty(entry.url),
                   normalizeBaseURL(entryURL).lowercased() == targetNorm,
                   let tok = nonEmpty(entry.token) {
                    return tok
                }
            }
        }
        if let topURL = nonEmpty(url),
           normalizeBaseURL(topURL).lowercased() == targetNorm,
           let tok = nonEmpty(token) {
            return tok
        }
        return nil
    }

    func fallbackToken() -> String? {
        if let defTok = nonEmpty(defaultNode()?.token) {
            return defTok
        }
        return nonEmpty(token)
    }
}

struct DiscoveredNode: Sendable {
    var name: String
    var transport: String
    var endpoint: String
    var hostName: String?
    var online: Bool
    var version: String?
    var permissions: [String: String]?
    var error: String?

    func toDictionary() -> [String: Any] {
        var dict: [String: Any] = [
            "name": name,
            "transport": transport,
            "endpoint": endpoint,
            "online": online
        ]
        if let hostName { dict["host_name"] = hostName }
        if let version { dict["version"] = version }
        if let permissions { dict["permissions"] = permissions }
        if let error { dict["error"] = error }
        return dict
    }
}

private struct TailscalePeerInfo: Sendable {
    let dnsName: String
    let hostName: String
    let online: Bool

    var shortName: String {
        if let dot = dnsName.firstIndex(of: ".") {
            return String(dnsName[..<dot])
        }
        return hostName.isEmpty ? dnsName : hostName
    }

    var endpoint: String {
        "https://\(dnsName):\(defaultTailscaleHTTPSPort)"
    }
}

struct GateClientConfig: Sendable {
    var socketPath: String
    var baseURL: String?
    var token: String?
    var allowTokenFallback: Bool
    var timeoutSeconds: Double = 30.0

    var isHTTPS: Bool {
        baseURL != nil
    }

    var endpoint: String {
        baseURL ?? socketPath
    }

    static var defaultSocketPath: String {
        defaultAppSupportURL.appendingPathComponent("gate.sock").path
    }

    static func resolve(
        socketOverride: String? = nil,
        urlOverride: String? = nil,
        hostOverride: String? = nil,
        tokenOverride: String? = nil,
        noToken: Bool = false,
        timeoutSeconds: Double = 30.0
    ) -> GateClientConfig {
        let env = ProcessInfo.processInfo.environment
        let envURL = nonEmpty(env["MAC_GATE_URL"])
        let envSocket = nonEmpty(env["MAC_GATE_SOCKET"])
        let envToken = nonEmpty(env["MAC_GATE_TOKEN"])
        let explicitToken = nonEmpty(tokenOverride)
        let defaultSocket = defaultSocketPath
        let clientConfig = ClientConfigFile.load()

        func resolveHTTPToken(configToken: String?) -> String? {
            if noToken { return nil }
            if let explicitToken { return explicitToken }
            if let envToken { return envToken }
            return nonEmpty(configToken)
        }

        func resolveSocketToken(configToken: String?) -> (token: String?, allowFallback: Bool) {
            if noToken { return (nil, false) }
            if let explicitToken { return (explicitToken, false) }
            if let envToken { return (envToken, false) }
            if let cfgTok = nonEmpty(configToken) { return (cfgTok, false) }
            return (nil, true)
        }

        // 1. Explicit --url or MAC_GATE_URL -> HTTPS
        if let rawURL = nonEmpty(urlOverride) ?? envURL {
            let normalized = normalizeBaseURL(rawURL)
            let matchedToken = clientConfig?.tokenMatching(url: normalized)
            return GateClientConfig(
                socketPath: defaultSocket,
                baseURL: normalized,
                token: resolveHTTPToken(configToken: matchedToken),
                allowTokenFallback: false,
                timeoutSeconds: timeoutSeconds
            )
        }

        // 2. Explicit --socket or MAC_GATE_SOCKET -> Unix socket
        if let rawSocket = nonEmpty(socketOverride) ?? envSocket {
            let expanded = (rawSocket as NSString).expandingTildeInPath
            let auth = resolveSocketToken(configToken: nil)
            return GateClientConfig(
                socketPath: expanded,
                baseURL: nil,
                token: auth.token,
                allowTokenFallback: auth.allowFallback,
                timeoutSeconds: timeoutSeconds
            )
        }

        // 3. Explicit --host -> client.json nodes[host] first, else probe matching Tailscale peer
        if let host = nonEmpty(hostOverride) {
            if let matched = clientConfig?.node(named: host)?.config {
                if let nodeURL = nonEmpty(matched.url) {
                    let normalized = normalizeBaseURL(nodeURL)
                    return GateClientConfig(
                        socketPath: defaultSocket,
                        baseURL: normalized,
                        token: resolveHTTPToken(configToken: matched.token),
                        allowTokenFallback: false,
                        timeoutSeconds: timeoutSeconds
                    )
                }
                if let nodeSock = nonEmpty(matched.socket) {
                    let expanded = (nodeSock as NSString).expandingTildeInPath
                    let auth = resolveSocketToken(configToken: matched.token)
                    return GateClientConfig(
                        socketPath: expanded,
                        baseURL: nil,
                        token: auth.token,
                        allowTokenFallback: auth.allowFallback,
                        timeoutSeconds: timeoutSeconds
                    )
                }
            }

            if let peer = SocketClient.probeTailscalePeer(matching: host) {
                let matchedToken = clientConfig?.tokenMatching(url: peer.endpoint)
                    ?? clientConfig?.fallbackToken()
                return GateClientConfig(
                    socketPath: defaultSocket,
                    baseURL: peer.endpoint,
                    token: resolveHTTPToken(configToken: matchedToken),
                    allowTokenFallback: false,
                    timeoutSeconds: timeoutSeconds
                )
            }

            let fallbackURL: String
            if host.hasPrefix("https://") || host.hasPrefix("http://") {
                fallbackURL = normalizeBaseURL(host)
            } else {
                fallbackURL = "https://\(host):\(defaultTailscaleHTTPSPort)"
            }
            let matchedToken = clientConfig?.tokenMatching(url: fallbackURL)
                ?? clientConfig?.fallbackToken()
            return GateClientConfig(
                socketPath: defaultSocket,
                baseURL: fallbackURL,
                token: resolveHTTPToken(configToken: matchedToken),
                allowTokenFallback: false,
                timeoutSeconds: timeoutSeconds
            )
        }

        // 4. Local default gate.sock exists on disk -> local Unix socket
        if FileManager.default.fileExists(atPath: defaultSocket) {
            let auth = resolveSocketToken(configToken: nil)
            return GateClientConfig(
                socketPath: defaultSocket,
                baseURL: nil,
                token: auth.token,
                allowTokenFallback: auth.allowFallback,
                timeoutSeconds: timeoutSeconds
            )
        }

        // 5. ~/.config/mac-gate/client.json (default_node or top-level url/socket)
        if let def = clientConfig?.defaultNode() {
            if let defURL = nonEmpty(def.url) {
                let normalized = normalizeBaseURL(defURL)
                return GateClientConfig(
                    socketPath: defaultSocket,
                    baseURL: normalized,
                    token: resolveHTTPToken(configToken: def.token),
                    allowTokenFallback: false,
                    timeoutSeconds: timeoutSeconds
                )
            }
            if let defSock = nonEmpty(def.socket) {
                let expanded = (defSock as NSString).expandingTildeInPath
                let auth = resolveSocketToken(configToken: def.token)
                return GateClientConfig(
                    socketPath: expanded,
                    baseURL: nil,
                    token: auth.token,
                    allowTokenFallback: auth.allowFallback,
                    timeoutSeconds: timeoutSeconds
                )
            }
        }

        // 6. Live Tailscale peer discovery -> first healthy MacGate node
        if let firstPeer = SocketClient.discoverFirstHealthyTailscalePeer() {
            let matchedToken = clientConfig?.tokenMatching(url: firstPeer.endpoint)
                ?? clientConfig?.fallbackToken()
            return GateClientConfig(
                socketPath: defaultSocket,
                baseURL: firstPeer.endpoint,
                token: resolveHTTPToken(configToken: matchedToken),
                allowTokenFallback: false,
                timeoutSeconds: timeoutSeconds
            )
        }

        // Fallback to default local socket path so error messages stay clear
        let auth = resolveSocketToken(configToken: nil)
        return GateClientConfig(
            socketPath: defaultSocket,
            baseURL: nil,
            token: auth.token,
            allowTokenFallback: auth.allowFallback,
            timeoutSeconds: timeoutSeconds
        )
    }

    static func loadLocalTokenFile() -> String? {
        let tokenURL = defaultAppSupportURL.appendingPathComponent("token")
        guard let raw = try? String(contentsOf: tokenURL, encoding: .utf8) else {
            return nil
        }
        return nonEmpty(raw)
    }
}

struct GateReply {
    let envelope: [String: Any]
    let rawResult: Any
    let result: [String: Any]
    let binary: Data
    let fd: Int32?
}

struct StreamSummary {
    let streamID: String
    let width: Int
    let height: Int
    let slots: Int
    let totalBytes: Int
    let frames: Int
    let nonzeroFrames: Int
    let fps: Double
    let meanCaptureToReadyUs: Double
    let p95CaptureToReadyUs: Double
    let elapsedSeconds: Double

    func toDictionary() -> [String: Any] {
        [
            "stream_id": streamID,
            "width": width,
            "height": height,
            "slots": slots,
            "total_bytes": totalBytes,
            "frames": frames,
            "nonzero_frames": nonzeroFrames,
            "fps": (fps * 100.0).rounded() / 100.0,
            "mean_capture_to_ready_us": (meanCaptureToReadyUs * 10.0).rounded() / 10.0,
            "p95_capture_to_ready_us": (p95CaptureToReadyUs * 10.0).rounded() / 10.0,
            "elapsed_s": (elapsedSeconds * 1000.0).rounded() / 1000.0
        ]
    }
}

private let ringMagic: [UInt8] = Array("MGRING01".utf8)
private let ringVersion: UInt32 = 1
private let ringHeaderBytes = 4096
private let slotMetaOffset = 64
private let slotMetaStride = 64

final class SocketClient {
    private var fd: Int32 = -1
    private var buffer = Data()
    private var nextID: Int = 1
    private(set) var config: GateClientConfig

    init(config: GateClientConfig) {
        self.config = config
    }

    deinit {
        close()
    }

    func connect() throws {
        if config.isHTTPS { return }
        if fd >= 0 { return }
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            throw GateError.syscall("socket", errno)
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        applyTimeout(sock: sock, seconds: config.timeoutSeconds)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(config.socketPath.utf8)
        let maxPath = MemoryLayout.size(ofValue: addr.sun_path)
        guard utf8.count < maxPath else {
            Darwin.close(sock)
            throw GateError.protocolError("Socket path too long: \(config.socketPath)")
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, byte) in utf8.enumerated() {
                raw[idx] = byte
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(sock, sa, addrLen)
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(sock)
            throw GateError.syscall("connect(\(config.socketPath))", err)
        }
        fd = sock
    }

    private func applyTimeout(sock: Int32, seconds: Double) {
        let clamped: Double
        if seconds.isFinite {
            clamped = min(max(0.05, seconds), 600.0)
        } else {
            clamped = 30.0
        }
        let whole = Int(clamped)
        let usec = Int32((clamped - Double(whole)) * 1_000_000.0)
        var tv = timeval(tv_sec: whole, tv_usec: usec)
        _ = setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    func setTimeout(seconds: Double) {
        config.timeoutSeconds = seconds
        if fd >= 0 {
            applyTimeout(sock: fd, seconds: seconds)
        }
    }

    func close() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
        buffer.removeAll(keepingCapacity: false)
    }

    private func sendAll(_ data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let n = Darwin.send(fd, base.advanced(by: sent), data.count - sent, 0)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw GateError.syscall("send", errno)
                }
                if n == 0 {
                    throw GateError.protocolError("Socket closed during send")
                }
                sent += n
            }
        }
    }

    private func recvWithFD() throws -> (Data, Int32?) {
        let chunkSize = 65536
        let ctrlSize = cmsgSpace(MemoryLayout<Int32>.size)
        let dataBuf = UnsafeMutableRawPointer.allocate(byteCount: chunkSize, alignment: 1)
        let ctrlBuf = UnsafeMutableRawPointer.allocate(byteCount: ctrlSize, alignment: MemoryLayout<cmsghdr>.alignment)
        defer {
            dataBuf.deallocate()
            ctrlBuf.deallocate()
        }

        while true {
            ctrlBuf.initializeMemory(as: UInt8.self, repeating: 0, count: ctrlSize)
            var iov = iovec(iov_base: dataBuf, iov_len: chunkSize)
            var msg = msghdr()
            msg.msg_iovlen = 1
            msg.msg_control = ctrlBuf
            msg.msg_controllen = socklen_t(ctrlSize)

            let n = withUnsafeMutablePointer(to: &iov) { iovPtr -> ssize_t in
                msg.msg_iov = iovPtr
                return Darwin.recvmsg(fd, &msg, 0)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw GateError.syscall("recvmsg", errno)
            }

            var receivedFD: Int32?
            let totalCtrl = Int(msg.msg_controllen)
            var offset = 0
            while offset + MemoryLayout<cmsghdr>.size <= totalCtrl {
                let hdr = ctrlBuf.load(fromByteOffset: offset, as: cmsghdr.self)
                let len = Int(hdr.cmsg_len)
                if len < MemoryLayout<cmsghdr>.size || offset + len > totalCtrl {
                    break
                }
                if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_RIGHTS {
                    let dataStart = offset + darwinAlign32(MemoryLayout<cmsghdr>.size)
                    let dataEnd = offset + len
                    var pos = dataStart
                    while pos + MemoryLayout<Int32>.size <= dataEnd {
                        let passed = ctrlBuf.loadUnaligned(fromByteOffset: pos, as: Int32.self)
                        if receivedFD == nil {
                            receivedFD = passed
                        } else {
                            Darwin.close(passed)
                        }
                        pos += MemoryLayout<Int32>.size
                    }
                }
                offset += darwinAlign32(len)
            }

            let bytes = n > 0 ? Data(bytes: dataBuf, count: n) : Data()
            return (bytes, receivedFD)
        }
    }

    private func readLineAndFD(captureFD: Bool) throws -> (Data, Int32?) {
        var capturedFD: Int32?
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer.prefix(upTo: nl)
                buffer.removeSubrange(...nl)
                return (Data(line), capturedFD)
            }

            let chunk: Data
            if captureFD && capturedFD == nil {
                let (bytes, incomingFD) = try recvWithFD()
                chunk = bytes
                if let incomingFD {
                    capturedFD = incomingFD
                }
            } else {
                let bufSize = 65536
                let tmp = UnsafeMutableRawPointer.allocate(byteCount: bufSize, alignment: 1)
                defer { tmp.deallocate() }
                var n: ssize_t = 0
                while true {
                    n = Darwin.recv(fd, tmp, bufSize, 0)
                    if n < 0 && errno == EINTR { continue }
                    break
                }
                if n < 0 {
                    if let capturedFD { Darwin.close(capturedFD) }
                    throw GateError.syscall("recv", errno)
                }
                chunk = n > 0 ? Data(bytes: tmp, count: n) : Data()
            }

            if chunk.isEmpty {
                if let capturedFD { Darwin.close(capturedFD) }
                throw GateError.protocolError("Socket closed before response newline")
            }
            buffer.append(chunk)
        }
    }

    private func readExact(_ count: Int) throws -> Data {
        if count <= 0 { return Data() }
        var out = Data()
        out.reserveCapacity(count)

        if !buffer.isEmpty {
            let take = min(count, buffer.count)
            out.append(buffer.prefix(take))
            buffer.removeFirst(take)
        }

        let tmpSize = 65536
        let tmp = UnsafeMutableRawPointer.allocate(byteCount: tmpSize, alignment: 1)
        defer { tmp.deallocate() }

        while out.count < count {
            let want = min(tmpSize, count - out.count)
            let n = Darwin.recv(fd, tmp, want, 0)
            if n < 0 {
                if errno == EINTR { continue }
                throw GateError.syscall("recv", errno)
            }
            if n == 0 {
                throw GateError.protocolError("Short binary payload (\(out.count)/\(count))")
            }
            out.append(tmp.assumingMemoryBound(to: UInt8.self), count: n)
        }
        return out
    }

    private static func validatedURL(from string: String) throws -> URL {
        guard let url = URL(string: string),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              url.host != nil else {
            throw GateError.protocolError("Invalid HTTP(S) URL: \(string)")
        }
        return url
    }

    private static func performSyncHTTP(
        request: URLRequest,
        timeoutSeconds: Double
    ) throws -> (data: Data, response: HTTPURLResponse) {
        let sessionCfg = URLSessionConfiguration.ephemeral
        sessionCfg.timeoutIntervalForRequest = max(0.2, timeoutSeconds)
        sessionCfg.timeoutIntervalForResource = max(1.0, timeoutSeconds + 5.0)
        sessionCfg.httpCookieAcceptPolicy = .never
        sessionCfg.urlCache = nil

        let session = URLSession(configuration: sessionCfg)
        defer { session.finishTasksAndInvalidate() }

        let resultBox = LockedValue<(Data?, URLResponse?, Error?)>((nil, nil, nil))
        let sem = DispatchSemaphore(value: 0)

        let task = session.dataTask(with: request) { data, response, error in
            resultBox.set((data, response, error))
            sem.signal()
        }
        task.resume()

        let waitResult = sem.wait(timeout: .now() + max(0.5, timeoutSeconds + 2.0))
        if waitResult == .timedOut {
            task.cancel()
            throw GateError.protocolError("HTTP request timed out after \(timeoutSeconds)s: \(request.url?.absoluteString ?? "")")
        }

        let (data, response, error) = resultBox.get()
        if let error {
            throw GateError.protocolError("HTTP transport failed: \(error.localizedDescription)")
        }
        guard let httpResp = response as? HTTPURLResponse else {
            throw GateError.protocolError("Expected HTTP response from \(request.url?.absoluteString ?? "")")
        }
        return (data ?? Data(), httpResp)
    }

    private func performHTTPRequest(
        baseURL: String,
        op: String,
        params: [String: Any],
        expectFD: Bool
    ) throws -> GateReply {
        if expectFD {
            throw GateError.protocolError("SCM_RIGHTS FD passing is local-socket only; use files.read over HTTP")
        }

        let normalized = normalizeBaseURL(baseURL)
        let rpcURL = try Self.validatedURL(from: "\(normalized)/v1/rpc")

        var req = URLRequest(url: rpcURL)
        req.httpMethod = "POST"
        req.timeoutInterval = max(0.2, config.timeoutSeconds)
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = nonEmpty(config.token) {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try JSONSerialization.data(
            withJSONObject: ["op": op, "params": params],
            options: []
        )

        let (body, httpResp) = try Self.performSyncHTTP(
            request: req,
            timeoutSeconds: config.timeoutSeconds
        )

        // Binary response path: X-MacGate-Result carries base64-encoded UTF-8 JSON metadata.
        if let encodedResult = httpResp.value(forHTTPHeaderField: "X-MacGate-Result"),
           !encodedResult.isEmpty {
            guard body.count <= maxBinaryResponseBytes else {
                throw GateError.protocolError("HTTP binary response exceeds limit (\(body.count) bytes)")
            }
            guard let decodedData = Data(base64Encoded: encodedResult) else {
                throw GateError.protocolError("Invalid base64 in X-MacGate-Result header")
            }
            let rawResult = try JSONSerialization.jsonObject(with: decodedData, options: [])
            let result = (rawResult as? [String: Any]) ?? [:]
            let envelope: [String: Any] = [
                "ok": true,
                "result": rawResult,
                "binary_len": body.count,
                "has_fd": false
            ]
            return GateReply(
                envelope: envelope,
                rawResult: rawResult,
                result: result,
                binary: body,
                fd: nil
            )
        }

        guard body.count <= maxJSONResponseBytes else {
            throw GateError.protocolError("HTTP JSON response exceeds limit (\(body.count) bytes)")
        }
        guard !body.isEmpty,
              let obj = (try? JSONSerialization.jsonObject(with: body, options: [])) as? [String: Any] else {
            throw GateError.protocolError("HTTP \(httpResp.statusCode): response is not a valid JSON object")
        }

        let ok = obj["ok"] as? Bool ?? false
        if !ok {
            let errObj = obj["error"] as? [String: Any]
            let code = errObj?["code"] as? String ?? "http_\(httpResp.statusCode)"
            let message = errObj?["message"] as? String ?? "HTTP request failed with status \(httpResp.statusCode)"
            throw GateError.rpc(code: code, message: message)
        }

        let rawResult: Any = obj["result"] ?? [String: Any]()
        let result = (rawResult as? [String: Any]) ?? [:]
        return GateReply(envelope: obj, rawResult: rawResult, result: result, binary: Data(), fd: nil)
    }

    private func performRequestOnce(
        op: String,
        params: [String: Any],
        expectFD: Bool
    ) throws -> GateReply {
        try connect()
        let reqID = nextID
        nextID += 1

        var req: [String: Any] = [
            "id": reqID,
            "op": op,
            "params": params
        ]
        if let token = config.token, !token.isEmpty {
            req["token"] = token
        }

        var lineData = try JSONSerialization.data(withJSONObject: req, options: [])
        lineData.append(0x0A)
        try sendAll(lineData)

        let (respLine, receivedFD) = try readLineAndFD(captureFD: true)
        guard let obj = try JSONSerialization.jsonObject(with: respLine) as? [String: Any] else {
            if let receivedFD { Darwin.close(receivedFD) }
            throw GateError.protocolError("Response is not a JSON object")
        }

        let ok = obj["ok"] as? Bool ?? false
        if !ok {
            if let receivedFD { Darwin.close(receivedFD) }
            let errObj = obj["error"] as? [String: Any]
            let code = errObj?["code"] as? String ?? "rpc_error"
            let message = errObj?["message"] as? String ?? "Unknown error"
            throw GateError.rpc(code: code, message: message)
        }

        let binaryLen = obj["binary_len"] as? Int ?? 0
        let binaryData = binaryLen > 0 ? try readExact(binaryLen) : Data()

        let hasFD = obj["has_fd"] as? Bool ?? false
        if expectFD && !hasFD {
            if let receivedFD { Darwin.close(receivedFD) }
            throw GateError.protocolError("Expected has_fd=true for \(op)")
        }
        if hasFD && receivedFD == nil {
            throw GateError.protocolError("Server reported has_fd=true for \(op), but no FD arrived")
        }

        let finalFD: Int32?
        if !hasFD, let receivedFD {
            Darwin.close(receivedFD)
            finalFD = nil
        } else {
            finalFD = receivedFD
        }

        let rawResult: Any = obj["result"] ?? [String: Any]()
        let result = (rawResult as? [String: Any]) ?? [:]
        return GateReply(envelope: obj, rawResult: rawResult, result: result, binary: binaryData, fd: finalFD)
    }

    func request(
        op: String,
        params: [String: Any] = [:],
        expectFD: Bool = false
    ) throws -> GateReply {
        if let baseURL = config.baseURL {
            return try performHTTPRequest(baseURL: baseURL, op: op, params: params, expectFD: expectFD)
        }

        do {
            return try performRequestOnce(op: op, params: params, expectFD: expectFD)
        } catch GateError.rpc(let code, let message) {
            if code == "unauthorized",
               config.allowTokenFallback,
               config.token == nil,
               let fileToken = GateClientConfig.loadLocalTokenFile() {
                config.token = fileToken
                config.allowTokenFallback = false
                close()
                return try performRequestOnce(op: op, params: params, expectFD: expectFD)
            }
            throw GateError.rpc(code: code, message: message)
        }
    }

    func readEvent(timeoutSeconds: Double? = nil) throws -> [String: Any]? {
        if fd < 0 { return nil }
        let previousTimeout = config.timeoutSeconds
        if let timeoutSeconds {
            applyTimeout(sock: fd, seconds: timeoutSeconds)
        }
        defer {
            if timeoutSeconds != nil && fd >= 0 {
                applyTimeout(sock: fd, seconds: previousTimeout)
            }
        }

        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let raw = Data(buffer.prefix(upTo: nl))
                buffer.removeSubrange(...nl)
                if raw.isEmpty { continue }
                guard let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
                    throw GateError.protocolError("Stream event is not a JSON object")
                }
                return obj
            }

            let bufSize = 65536
            let tmp = UnsafeMutableRawPointer.allocate(byteCount: bufSize, alignment: 1)
            defer { tmp.deallocate() }
            var n: ssize_t = 0
            while true {
                n = Darwin.recv(fd, tmp, bufSize, 0)
                if n < 0 && errno == EINTR { continue }
                break
            }
            if n < 0 {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK {
                    return nil
                }
                throw GateError.syscall("recv(event)", err)
            }
            if n == 0 {
                return nil
            }
            buffer.append(tmp.assumingMemoryBound(to: UInt8.self), count: n)
        }
    }

    func sendStop() {
        guard fd >= 0 else { return }
        if let data = try? JSONSerialization.data(withJSONObject: ["op": "stream.stop", "params": [:]]) {
            var line = data
            line.append(0x0A)
            try? sendAll(line)
        }
    }

    func stream(op: String, params: [String: Any] = [:], seconds: Double) throws -> StreamSummary {
        if config.isHTTPS {
            throw GateError.protocolError("SCM_RIGHTS ring-buffer streaming is local-socket only; use camera.snap or screen.snap over HTTP")
        }

        let clampedSeconds = max(0.2, seconds)
        setTimeout(seconds: max(15.0, clampedSeconds + 10.0))

        let reply = try request(op: op, params: params, expectFD: true)
        guard let shmFD = reply.fd else {
            throw GateError.protocolError("No shm ring buffer FD received for \(op)")
        }
        defer { Darwin.close(shmFD) }

        let res = reply.result
        let streamID = (res["stream_id"] as? String) ?? "unknown"
        let totalBytes = (res["total_bytes"] as? Int) ?? 0
        guard totalBytes >= ringHeaderBytes else {
            throw GateError.protocolError("Invalid shm ring total_bytes: \(totalBytes)")
        }

        guard let mapped = Darwin.mmap(nil, totalBytes, PROT_READ, MAP_SHARED, shmFD, 0),
              mapped != MAP_FAILED else {
            throw GateError.syscall("mmap", errno)
        }
        defer { Darwin.munmap(mapped, totalBytes) }

        // Verify ring header
        for i in 0..<8 {
            if mapped.load(fromByteOffset: i, as: UInt8.self) != ringMagic[i] {
                throw GateError.protocolError("Invalid shm ring magic header")
            }
        }
        let version = mapped.loadUnaligned(fromByteOffset: 8, as: UInt32.self).littleEndian
        let slots = Int(mapped.loadUnaligned(fromByteOffset: 12, as: UInt32.self).littleEndian)
        let headerBytes = Int(mapped.loadUnaligned(fromByteOffset: 16, as: UInt32.self).littleEndian)
        let slotBytes = Int(mapped.loadUnaligned(fromByteOffset: 20, as: UInt32.self).littleEndian)

        guard version == ringVersion else {
            throw GateError.protocolError("Unsupported shm ring version: \(version)")
        }
        guard slots > 0, slotBytes > 0, headerBytes + slots * slotBytes <= totalBytes else {
            throw GateError.protocolError("Invalid shm ring geometry: slots=\(slots) slot_bytes=\(slotBytes) total=\(totalBytes)")
        }

        var width = (res["width"] as? Int) ?? 0
        var height = (res["height"] as? Int) ?? 0
        var frames = 0
        var nonzeroFrames = 0
        var captureUs: [Double] = []
        var firstFrameNs: UInt64?
        var lastFrameNs: UInt64?

        let startNs = DispatchTime.now().uptimeNanoseconds
        let deadlineNs = startNs + UInt64(clampedSeconds * 1_000_000_000.0)

        while true {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            let remaining = nowNs >= deadlineNs ? 0.0 : Double(deadlineNs - nowNs) / 1_000_000_000.0
            if remaining <= 0.0 && frames > 0 {
                break
            }
            let waitS = frames > 0 ? max(0.25, remaining) : max(3.0, remaining)
            guard let event = try readEvent(timeoutSeconds: waitS) else {
                if frames > 0 { break }
                throw GateError.protocolError("Stream \(op) ended or timed out with 0 frames")
            }
            if (event["event"] as? String) != "frame" {
                continue
            }
            let slot = (event["slot"] as? Int) ?? 0
            guard slot >= 0 && slot < slots else { continue }

            let metaOff = slotMetaOffset + slot * slotMetaStride
            let slotWidth = Int(mapped.loadUnaligned(fromByteOffset: metaOff + 16, as: UInt32.self).littleEndian)
            let slotHeight = Int(mapped.loadUnaligned(fromByteOffset: metaOff + 20, as: UInt32.self).littleEndian)
            let bytesPerRow = Int(mapped.loadUnaligned(fromByteOffset: metaOff + 24, as: UInt32.self).littleEndian)
            let byteLen = Int(mapped.loadUnaligned(fromByteOffset: metaOff + 28, as: UInt32.self).littleEndian)
            let capUs = Double(mapped.loadUnaligned(fromByteOffset: metaOff + 32, as: UInt32.self).littleEndian)

            guard byteLen > 0 && byteLen <= slotBytes else {
                throw GateError.protocolError("Slot \(slot) has invalid byte_len=\(byteLen)")
            }

            let pixelOff = headerBytes + slot * slotBytes
            var hasNonzero = false
            if slotWidth > 0 && slotHeight > 0 && bytesPerRow >= slotWidth * 4 {
                for gy in 0..<5 {
                    let y = min(slotHeight - 1, Int((Double(gy) + 0.5) * Double(slotHeight) / 5.0))
                    let rowOff = pixelOff + y * bytesPerRow
                    for gx in 0..<5 {
                        let x = min(slotWidth - 1, Int((Double(gx) + 0.5) * Double(slotWidth) / 5.0))
                        let off = rowOff + x * 4
                        if off + 3 < pixelOff + byteLen {
                            let val = mapped.loadUnaligned(fromByteOffset: off, as: UInt32.self)
                            if val != 0 {
                                hasNonzero = true
                                break
                            }
                        }
                    }
                    if hasNonzero { break }
                }
            }

            let frameNowNs = DispatchTime.now().uptimeNanoseconds
            if firstFrameNs == nil { firstFrameNs = frameNowNs }
            lastFrameNs = frameNowNs
            width = slotWidth
            height = slotHeight
            frames += 1
            if hasNonzero { nonzeroFrames += 1 }
            captureUs.append(capUs)
        }

        sendStop()
        close()

        guard frames > 0 else {
            throw GateError.protocolError("Stream \(op) delivered 0 frames within \(clampedSeconds)s")
        }

        let elapsed: Double
        if let f = firstFrameNs, let l = lastFrameNs, l > f {
            elapsed = Double(l - f) / 1_000_000_000.0
        } else {
            elapsed = clampedSeconds
        }
        let fps = frames > 1 ? Double(frames) / max(0.001, elapsed) : Double(frames) / clampedSeconds
        let meanCap = captureUs.reduce(0.0, +) / Double(captureUs.count)
        let sortedCap = captureUs.sorted()
        let p95Idx = min(sortedCap.count - 1, max(0, Int((0.95 * Double(sortedCap.count - 1)).rounded())))
        let p95Cap = sortedCap[p95Idx]

        return StreamSummary(
            streamID: streamID,
            width: width,
            height: height,
            slots: slots,
            totalBytes: totalBytes,
            frames: frames,
            nonzeroFrames: nonzeroFrames,
            fps: fps,
            meanCaptureToReadyUs: meanCap,
            p95CaptureToReadyUs: p95Cap,
            elapsedSeconds: elapsed
        )
    }

    // MARK: - Discovery & Health Probing

    private static func probeHealth(
        baseURL: String,
        timeoutSeconds: Double = 1.2
    ) -> (ok: Bool, hostName: String?, version: String?, error: String?) {
        let normalized = normalizeBaseURL(baseURL)
        guard let url = try? validatedURL(from: "\(normalized)/v1/health") else {
            return (false, nil, nil, "Invalid URL: \(baseURL)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = timeoutSeconds
        do {
            let (data, httpResp) = try performSyncHTTP(request: req, timeoutSeconds: timeoutSeconds)
            guard (200...299).contains(httpResp.statusCode) else {
                return (false, nil, nil, "HTTP \(httpResp.statusCode)")
            }
            guard data.count <= maxJSONResponseBytes,
                  let obj = (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any],
                  (obj["ok"] as? Bool) == true,
                  (obj["service"] as? String) == "mac-gate" else {
                return (false, nil, nil, "Not a MacGate health endpoint")
            }
            return (true, nonEmpty(obj["host_name"] as? String), nonEmpty(obj["version"] as? String), nil)
        } catch {
            return (false, nil, nil, "\(error)")
        }
    }

    private static func extractPermissions(from status: [String: Any]) -> [String: String]? {
        guard let rawPerms = status["permissions"] as? [String: Any], !rawPerms.isEmpty else {
            return nil
        }
        var perms: [String: String] = [:]
        for (k, v) in rawPerms {
            if let s = v as? String {
                perms[k] = s
            }
        }
        return perms.isEmpty ? nil : perms
    }

    private static func locateTailscaleBinary() -> String? {
        let candidates = [
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale",
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/usr/bin/tailscale"
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            return path
        }
        return nil
    }

    private static func listOnlineTailscalePeers() -> [TailscalePeerInfo] {
        guard let bin = locateTailscaleBinary() else {
            return []
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = ["status", "--json"]
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            outPipe.fileHandleForReading.closeFile()
            errPipe.fileHandleForReading.closeFile()
            return []
        }

        let outBox = LockedValue<Data>(Data())
        let readGroup = DispatchGroup()
        let outHandle = outPipe.fileHandleForReading
        let errHandle = errPipe.fileHandleForReading
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            defer {
                try? outHandle.close()
                readGroup.leave()
            }
            let data = outHandle.readDataToEndOfFile()
            outBox.set(data)
        }
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            defer {
                try? errHandle.close()
                readGroup.leave()
            }
            _ = errHandle.readDataToEndOfFile()
        }

        let sem = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in sem.signal() }
        if sem.wait(timeout: .now() + 2.5) == .timedOut {
            proc.terminate()
            if sem.wait(timeout: .now() + 0.5) == .timedOut {
                kill(proc.processIdentifier, SIGKILL)
                _ = sem.wait(timeout: .now() + 0.5)
            }
            _ = readGroup.wait(timeout: .now() + 0.5)
            return []
        }
        _ = readGroup.wait(timeout: .now() + 1.0)

        let stdoutData = outBox.get()

        guard proc.terminationStatus == 0,
              !stdoutData.isEmpty,
              let root = (try? JSONSerialization.jsonObject(with: stdoutData, options: [])) as? [String: Any],
              let peerMap = root["Peer"] as? [String: [String: Any]] else {
            return []
        }

        var peers: [TailscalePeerInfo] = []
        for entry in peerMap.values {
            guard (entry["Online"] as? Bool) == true else { continue }
            var dns = (entry["DNSName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            while dns.hasSuffix(".") { dns.removeLast() }
            guard !dns.isEmpty else { continue }
            let host = (entry["HostName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            peers.append(TailscalePeerInfo(dnsName: dns, hostName: host, online: true))
        }
        return peers.sorted { $0.dnsName.lowercased() < $1.dnsName.lowercased() }
    }

    fileprivate static func probeTailscalePeer(matching host: String) -> DiscoveredNode? {
        let needle = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let peers = listOnlineTailscalePeers()
        let matched = peers.filter { peer in
            peer.dnsName.lowercased() == needle
                || peer.shortName.lowercased() == needle
                || peer.hostName.lowercased() == needle
        }
        guard !matched.isEmpty else { return nil }

        for peer in matched {
            let health = probeHealth(baseURL: peer.endpoint, timeoutSeconds: 1.2)
            if health.ok {
                return DiscoveredNode(
                    name: peer.shortName,
                    transport: "https",
                    endpoint: peer.endpoint,
                    hostName: health.hostName ?? nonEmpty(peer.hostName),
                    online: true,
                    version: health.version,
                    permissions: nil,
                    error: nil
                )
            }
        }
        return nil
    }

    fileprivate static func discoverFirstHealthyTailscalePeer() -> DiscoveredNode? {
        let peers = listOnlineTailscalePeers()
        guard !peers.isEmpty else { return nil }

        let group = DispatchGroup()
        let hits = LockedList<DiscoveredNode>()
        for peer in peers {
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { group.leave() }
                let health = probeHealth(baseURL: peer.endpoint, timeoutSeconds: 1.2)
                if health.ok {
                    hits.append(DiscoveredNode(
                        name: peer.shortName,
                        transport: "https",
                        endpoint: peer.endpoint,
                        hostName: health.hostName ?? nonEmpty(peer.hostName),
                        online: true,
                        version: health.version,
                        permissions: nil,
                        error: nil
                    ))
                }
            }
        }
        _ = group.wait(timeout: .now() + 2.5)
        return hits.snapshot().sorted { $0.name.lowercased() < $1.name.lowercased() }.first
    }

    static func discoverNodes(configToken: String? = nil) -> [DiscoveredNode] {
        var nodes: [DiscoveredNode] = []
        var seenEndpoints: Set<String> = []
        let envToken = nonEmpty(ProcessInfo.processInfo.environment["MAC_GATE_TOKEN"])
        let clientConfig = ClientConfigFile.load()

        func markSeen(transport: String, endpoint: String) -> Bool {
            let key: String
            if transport == "https" {
                key = "https:\(normalizeBaseURL(endpoint).lowercased())"
            } else {
                key = "unix:\((endpoint as NSString).expandingTildeInPath)"
            }
            return seenEndpoints.insert(key).inserted
        }

        func probeSocket(name: String, socketPath: String, token: String?) -> DiscoveredNode {
            let expanded = (socketPath as NSString).expandingTildeInPath
            let authToken = nonEmpty(configToken) ?? envToken ?? nonEmpty(token)
            let cfg = GateClientConfig(
                socketPath: expanded,
                baseURL: nil,
                token: authToken,
                allowTokenFallback: authToken == nil,
                timeoutSeconds: 1.5
            )
            let client = SocketClient(config: cfg)
            defer { client.close() }
            do {
                let reply = try client.request(op: "status")
                return DiscoveredNode(
                    name: name,
                    transport: "unix",
                    endpoint: expanded,
                    hostName: nonEmpty(reply.result["host_name"] as? String),
                    online: true,
                    version: nonEmpty(reply.result["version"] as? String),
                    permissions: extractPermissions(from: reply.result),
                    error: nil
                )
            } catch {
                return DiscoveredNode(
                    name: name,
                    transport: "unix",
                    endpoint: expanded,
                    hostName: nil,
                    online: false,
                    version: nil,
                    permissions: nil,
                    error: "\(error)"
                )
            }
        }

        func probeHTTPNode(name: String, rawURL: String, token: String?) -> DiscoveredNode {
            let normalized = normalizeBaseURL(rawURL)
            let health = probeHealth(baseURL: normalized, timeoutSeconds: 1.2)
            guard health.ok else {
                return DiscoveredNode(
                    name: name,
                    transport: "https",
                    endpoint: normalized,
                    hostName: nil,
                    online: false,
                    version: nil,
                    permissions: nil,
                    error: health.error ?? "Unreachable"
                )
            }

            let effectiveToken = nonEmpty(configToken) ?? envToken ?? nonEmpty(token)
            var permissions: [String: String]?
            var hostName = health.hostName
            var version = health.version
            var statusErr: String?

            if let effectiveToken {
                let cfg = GateClientConfig(
                    socketPath: GateClientConfig.defaultSocketPath,
                    baseURL: normalized,
                    token: effectiveToken,
                    allowTokenFallback: false,
                    timeoutSeconds: 1.5
                )
                let client = SocketClient(config: cfg)
                do {
                    let reply = try client.request(op: "status")
                    permissions = extractPermissions(from: reply.result)
                    if let h = nonEmpty(reply.result["host_name"] as? String) { hostName = h }
                    if let v = nonEmpty(reply.result["version"] as? String) { version = v }
                } catch {
                    statusErr = "\(error)"
                }
            }

            return DiscoveredNode(
                name: name,
                transport: "https",
                endpoint: normalized,
                hostName: hostName,
                online: true,
                version: version,
                permissions: permissions,
                error: statusErr
            )
        }

        // 1. Local gate.sock (if present)
        let localSocket = GateClientConfig.defaultSocketPath
        if FileManager.default.fileExists(atPath: localSocket),
           markSeen(transport: "unix", endpoint: localSocket) {
            nodes.append(probeSocket(name: "local", socketPath: localSocket, token: nil))
        }

        // 2. Entries in ~/.config/mac-gate/client.json
        if let clientConfig {
            if let configuredNodes = clientConfig.nodes {
                for name in configuredNodes.keys.sorted() {
                    guard let entry = configuredNodes[name] else { continue }
                    if let rawURL = nonEmpty(entry.url), markSeen(transport: "https", endpoint: rawURL) {
                        nodes.append(probeHTTPNode(name: name, rawURL: rawURL, token: entry.token))
                    } else if let rawSock = nonEmpty(entry.socket), markSeen(transport: "unix", endpoint: rawSock) {
                        nodes.append(probeSocket(name: name, socketPath: rawSock, token: entry.token))
                    }
                }
            }
            if let topURL = nonEmpty(clientConfig.url), markSeen(transport: "https", endpoint: topURL) {
                let topName = nonEmpty(clientConfig.default_node) ?? "default"
                nodes.append(probeHTTPNode(name: topName, rawURL: topURL, token: clientConfig.token))
            } else if let topSock = nonEmpty(clientConfig.socket), markSeen(transport: "unix", endpoint: topSock) {
                let topName = nonEmpty(clientConfig.default_node) ?? "default"
                nodes.append(probeSocket(name: topName, socketPath: topSock, token: clientConfig.token))
            }
        }

        // 3. Online Tailscale peers (deduplicated against configured endpoints)
        let peersToProbe = listOnlineTailscalePeers().filter { peer in
            markSeen(transport: "https", endpoint: peer.endpoint)
        }
        if !peersToProbe.isEmpty {
            let group = DispatchGroup()
            let discoveredPeers = LockedList<DiscoveredNode>()
            let fallbackTok = clientConfig?.fallbackToken()

            for peer in peersToProbe {
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { group.leave() }
                    let health = probeHealth(baseURL: peer.endpoint, timeoutSeconds: 1.2)
                    guard health.ok else { return }
                    let token = nonEmpty(configToken) ?? envToken ?? clientConfig?.tokenMatching(url: peer.endpoint) ?? fallbackTok
                    var permissions: [String: String]?
                    var hostName = health.hostName ?? nonEmpty(peer.hostName)
                    var version = health.version
                    if let token {
                        let cfg = GateClientConfig(
                            socketPath: GateClientConfig.defaultSocketPath,
                            baseURL: peer.endpoint,
                            token: token,
                            allowTokenFallback: false,
                            timeoutSeconds: 1.5
                        )
                        let client = SocketClient(config: cfg)
                        if let reply = try? client.request(op: "status") {
                            permissions = extractPermissions(from: reply.result)
                            if let h = nonEmpty(reply.result["host_name"] as? String) { hostName = h }
                            if let v = nonEmpty(reply.result["version"] as? String) { version = v }
                        }
                    }
                    discoveredPeers.append(DiscoveredNode(
                        name: peer.shortName,
                        transport: "https",
                        endpoint: peer.endpoint,
                        hostName: hostName,
                        online: true,
                        version: version,
                        permissions: permissions,
                        error: nil
                    ))
                }
            }
            _ = group.wait(timeout: .now() + 4.0)
            nodes.append(contentsOf: discoveredPeers.snapshot().sorted { $0.name.lowercased() < $1.name.lowercased() })
        }

        return nodes
    }
}

func readAllFromFD(_ fd: Int32) throws -> Data {
    defer { Darwin.close(fd) }
    var out = Data()
    let chunkSize = 65536
    let buf = UnsafeMutableRawPointer.allocate(byteCount: chunkSize, alignment: 1)
    defer { buf.deallocate() }

    while true {
        let n = Darwin.read(fd, buf, chunkSize)
        if n < 0 {
            if errno == EINTR { continue }
            throw GateError.syscall("read(passed_fd)", errno)
        }
        if n == 0 { break }
        out.append(buf.assumingMemoryBound(to: UInt8.self), count: n)
    }
    return out
}
