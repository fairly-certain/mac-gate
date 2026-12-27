import Darwin
import Foundation

public final class HTTPBridgeServer: @unchecked Sendable {
    private let configuredPort: UInt16
    private var boundPort: UInt16?

    public var port: UInt16 {
        stateLock.withLock { boundPort ?? configuredPort }
    }

    private static let maxHeaderBytes = 32 * 1024
    private static let maxBodyBytes = 1 * 1024 * 1024
    private static let readBufferSize = 8_192
    private static let readTimeoutSeconds = 15
    private static let writeTimeoutSeconds = 30
    private static let unsupportedOps: Set<String> = [
        "camera.stream.start",
        "screen.stream.start",
        "files.open",
    ]
    private static let headerTerminator = Data([0x0D, 0x0A, 0x0D, 0x0A])

    private let tailscale: TailscaleHelper
    private let handler: RequestHandler

    private let acceptQueue = DispatchQueue(label: "mac-gate.http.accept", qos: .userInitiated)
    private let clientsQueue = DispatchQueue(
        label: "mac-gate.http.clients",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private let stateLock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false
    private var connections: [UUID: HTTPConnection] = [:]

    public init(
        port: UInt16 = 7337,
        tailscale: TailscaleHelper,
        handler: @escaping RequestHandler
    ) {
        self.configuredPort = port
        self.tailscale = tailscale
        self.handler = handler
    }

    public func start() throws {
        stateLock.lock()
        guard !isRunning else {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        _ = signal(SIGPIPE, SIG_IGN)

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw PeerAuthenticator.posixError(errno, message: "socket(AF_INET) failed")
        }

        var reuseAddr: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuseAddr, socklen_t(MemoryLayout<Int32>.size))
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = configuredPort.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let bindStatus = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindStatus == 0 else {
            let err = errno
            close(fd)
            throw PeerAuthenticator.posixError(err, message: "bind(127.0.0.1:\(configuredPort)) failed")
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let getsockStatus = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                getsockname(fd, saPtr, &boundLen)
            }
        }
        guard getsockStatus == 0 else {
            let err = errno
            close(fd)
            throw PeerAuthenticator.posixError(err, message: "getsockname(127.0.0.1:\(configuredPort)) failed")
        }
        let assignedPort = UInt16(bigEndian: boundAddr.sin_port)

        guard listen(fd, 64) == 0 else {
            let err = errno
            close(fd)
            throw PeerAuthenticator.posixError(err, message: "listen(127.0.0.1:\(assignedPort)) failed")
        }

        stateLock.lock()
        boundPort = assignedPort
        listenFD = fd
        isRunning = true
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        guard isRunning || listenFD >= 0 else {
            stateLock.unlock()
            return
        }
        isRunning = false
        boundPort = nil
        let fd = listenFD
        listenFD = -1
        let activeConnections = Array(connections.values)
        connections.removeAll()
        stateLock.unlock()

        if fd >= 0 {
            _ = shutdown(fd, SHUT_RDWR)
            close(fd)
        }
        for conn in activeConnections {
            conn.requestStop()
        }
    }

    deinit {
        stop()
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            stateLock.lock()
            let running = isRunning
            stateLock.unlock()
            if !running {
                break
            }

            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                let err = errno
                if err == EINTR {
                    continue
                }
                stateLock.lock()
                let stillRunning = isRunning
                stateLock.unlock()
                if !stillRunning || err == EBADF || err == EINVAL {
                    break
                }
                if err == EMFILE || err == ENFILE {
                    usleep(10_000)
                    continue
                }
                break
            }

            configureClientSocket(clientFD)
            let connection = HTTPConnection(fd: clientFD)

            stateLock.lock()
            if !isRunning {
                stateLock.unlock()
                connection.closeFDOnce()
                break
            }
            connections[connection.id] = connection
            stateLock.unlock()

            clientsQueue.async { [weak self] in
                guard let self else {
                    connection.closeFDOnce()
                    return
                }
                self.handleClient(connection: connection)
            }
        }
    }

    private func configureClientSocket(_ fd: Int32) {
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var rcvTimeout = timeval(tv_sec: Self.readTimeoutSeconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeout, socklen_t(MemoryLayout<timeval>.size))

        var sndTimeout = timeval(tv_sec: Self.writeTimeoutSeconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTimeout, socklen_t(MemoryLayout<timeval>.size))
    }

    private func removeConnection(_ id: UUID) {
        stateLock.lock()
        connections.removeValue(forKey: id)
        stateLock.unlock()
    }

    private func handleClient(connection: HTTPConnection) {
        defer {
            removeConnection(connection.id)
            connection.closeFDOnce()
        }

        let request: ParsedHTTPRequest
        switch readRequest(fd: connection.fd) {
        case .success(let req):
            request = req
        case .failure(let errorResponse):
            sendJSONError(
                fd: connection.fd,
                status: errorResponse.status,
                reason: errorResponse.reason,
                code: errorResponse.code,
                message: errorResponse.message
            )
            return
        }

        // Security check 1: reject any request carrying a non-empty Origin header.
        if let origin = request.headers["origin"], !origin.trimmingCharacters(in: .whitespaces).isEmpty {
            sendJSONError(
                fd: connection.fd,
                status: 403,
                reason: "Forbidden",
                code: "forbidden",
                message: "Browser Origin header is not allowed"
            )
            return
        }

        // Security check 2: strictly validate Host header against loopback / *.ts.net.
        guard let host = request.headers["host"], Self.isAllowedHostHeader(host) else {
            sendJSONError(
                fd: connection.fd,
                status: 403,
                reason: "Forbidden",
                code: "forbidden",
                message: "Invalid Host header"
            )
            return
        }

        switch (request.method, request.path) {
        case ("GET", "/v1/health"):
            let payload = HTTPHealthResponse(
                ok: true,
                service: "mac-gate",
                version: MacGateBuildInfo.version,
                hostName: tailscale.localHostName()
            )
            sendEncodableJSON(fd: connection.fd, status: 200, reason: "OK", payload: payload)

        case ("GET", "/v1/status"):
            guard let bearerToken = Self.extractBearerToken(from: request.headers["authorization"]) else {
                sendJSONError(
                    fd: connection.fd,
                    status: 401,
                    reason: "Unauthorized",
                    code: "unauthorized",
                    message: "Missing or invalid Authorization Bearer token"
                )
                return
            }
            let caller = buildCallerIdentity(from: request.headers)
            let gateReq = GateRequest(op: "status", token: bearerToken, params: [:])
            dispatchRPC(fd: connection.fd, op: "status", params: [:], gateRequest: gateReq, caller: caller)

        case ("POST", "/v1/rpc"):
            guard let bearerToken = Self.extractBearerToken(from: request.headers["authorization"]) else {
                sendJSONError(
                    fd: connection.fd,
                    status: 401,
                    reason: "Unauthorized",
                    code: "unauthorized",
                    message: "Missing or invalid Authorization Bearer token"
                )
                return
            }

            let rpcReq: HTTPRPCRequest
            do {
                rpcReq = try JSONDecoder().decode(HTTPRPCRequest.self, from: request.body)
            } catch {
                sendJSONError(
                    fd: connection.fd,
                    status: 400,
                    reason: "Bad Request",
                    code: "invalid_params",
                    message: "Invalid JSON body: \(error.localizedDescription)"
                )
                return
            }

            let op = rpcReq.op.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !op.isEmpty else {
                sendJSONError(
                    fd: connection.fd,
                    status: 400,
                    reason: "Bad Request",
                    code: "invalid_params",
                    message: "Missing op field"
                )
                return
            }

            if Self.unsupportedOps.contains(op) {
                sendJSONError(
                    fd: connection.fd,
                    status: 400,
                    reason: "Bad Request",
                    code: "http_unsupported",
                    message: "Operation not supported over HTTP; use camera.snap, screen.snap, or files.read"
                )
                return
            }

            let params = rpcReq.params ?? [:]
            if let ceilingErr = HardCeilingPolicy.checkControlOpCeiling(op) {
                sendJSONError(
                    fd: connection.fd,
                    status: 403,
                    reason: "Forbidden",
                    code: ceilingErr.code,
                    message: ceilingErr.message
                )
                return
            }
            if op == "tokens.create", let rawScopes = params["scopes"]?.arrayValue {
                let requestedScopes = rawScopes.compactMap(\.stringValue)
                if let ceilingErr = HardCeilingPolicy.checkHTTPTokenCreateScopes(requestedScopes) {
                    sendJSONError(
                        fd: connection.fd,
                        status: 403,
                        reason: "Forbidden",
                        code: ceilingErr.code,
                        message: ceilingErr.message
                    )
                    return
                }
            }
            if op == "pick.file" && params["open_fd"]?.boolValue == true {
                sendJSONError(
                    fd: connection.fd,
                    status: 400,
                    reason: "Bad Request",
                    code: "http_unsupported",
                    message: "pick.file with open_fd=true is local-socket only; omit open_fd over HTTP"
                )
                return
            }
            let caller = buildCallerIdentity(from: request.headers)
            let gateReq = GateRequest(op: op, token: bearerToken, params: params)
            dispatchRPC(fd: connection.fd, op: op, params: params, gateRequest: gateReq, caller: caller)

        default:
            sendJSONError(
                fd: connection.fd,
                status: 404,
                reason: "Not Found",
                code: "not_found",
                message: "Not found"
            )
        }
    }

    private func buildCallerIdentity(from headers: [String: String]) -> CallerIdentity {
        let forwardedIP = headers["x-forwarded-for"]?
            .split(separator: ",", maxSplits: 1)
            .first
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .flatMap { $0.isEmpty ? nil : $0 }

        let tsUserLogin = Self.nonEmpty(headers["tailscale-user-login"])
        let tsUserName = Self.nonEmpty(headers["tailscale-user-name"])
        let tsUser = tsUserLogin ?? tsUserName

        var peerInfo: TailscalePeerInfo?
        if let ip = forwardedIP, ip.hasPrefix("100.") {
            peerInfo = tailscale.whois(ip: ip)
        }

        let processName: String
        if let peerHostName = peerInfo?.hostName, !peerHostName.isEmpty {
            processName = "ts:\(peerHostName)"
        } else if let tsUser {
            processName = "ts:\(tsUser)"
        } else {
            processName = "http:127.0.0.1"
        }

        return CallerIdentity(
            pid: 0,
            uid: UInt32.max,
            gid: UInt32.max,
            executablePath: "http://127.0.0.1:\(port)",
            processName: processName,
            teamID: nil,
            signingID: tsUser ?? peerInfo?.userLogin,
            cdHash: nil,
            signatureValid: false,
            authMethod: .denied,
            transport: "http"
        )
    }

    private func dispatchRPC(
        fd: Int32,
        op: String,
        params: [String: JSONValue],
        gateRequest: GateRequest,
        caller: CallerIdentity
    ) {
        let dummyEventWriter = StreamEventWriter { _ in false }
        let outcome = invokeHandler(request: gateRequest, caller: caller, eventWriter: dummyEventWriter)

        switch outcome {
        case .success(let routeResult):
            if let transferredFD = routeResult.fdToTransfer, routeResult.closeFDAfterSend {
                close(transferredFD)
            }
            if let stream = routeResult.stream {
                stream.stop()
            }

            if let binary = routeResult.binaryPayload {
                let resultData = (try? JSONEncoder().encode(routeResult.result)) ?? Data("{}".utf8)
                let encodedHeader = resultData.base64EncodedString()
                let contentType = Self.binaryContentType(op: op, params: params, result: routeResult.result)
                sendResponse(
                    fd: fd,
                    status: 200,
                    reason: "OK",
                    contentType: contentType,
                    extraHeaders: [("X-MacGate-Result", encodedHeader)],
                    body: binary
                )
            } else {
                let payload = HTTPSuccessResponse(ok: true, result: routeResult.result)
                sendEncodableJSON(fd: fd, status: 200, reason: "OK", payload: payload)
            }

        case .failure(let err):
            let (status, reason) = Self.httpStatus(for: err.code)
            sendJSONError(fd: fd, status: status, reason: reason, code: err.code, message: err.message)
        }
    }

    private func invokeHandler(
        request: GateRequest,
        caller: CallerIdentity,
        eventWriter: StreamEventWriter
    ) -> Result<RouteResult, GateError> {
        let box = HTTPResultBox()
        let sem = DispatchSemaphore(value: 0)
        let handler = self.handler
        Task.detached {
            let outcome = await handler(request, caller, eventWriter)
            box.store(outcome)
            sem.signal()
        }
        sem.wait()
        return box.load() ?? .failure(GateError(code: "internal_error", message: "Handler returned no result"))
    }

    private func readRequest(fd: Int32) -> Result<ParsedHTTPRequest, ParseFailure> {
        var buffer = Data()
        buffer.reserveCapacity(2048)
        var readBuf = [UInt8](repeating: 0, count: Self.readBufferSize)

        var headerEndRange: Range<Data.Index>?
        while headerEndRange == nil {
            let bytesRead = readBuf.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return read(fd, base, rawBuf.count)
            }
            if bytesRead == 0 {
                return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Incomplete HTTP request"))
            }
            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    return .failure(ParseFailure(status: 408, reason: "Request Timeout", code: "timeout", message: "Request timed out"))
                }
                return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Failed to read HTTP request"))
            }

            buffer.append(contentsOf: readBuf.prefix(bytesRead))
            headerEndRange = buffer.range(of: Self.headerTerminator)
            if headerEndRange == nil && buffer.count > Self.maxHeaderBytes {
                return .failure(ParseFailure(status: 431, reason: "Request Header Fields Too Large", code: "invalid_request", message: "Headers exceed 32 KiB limit"))
            }
        }

        guard let range = headerEndRange else {
            return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Malformed HTTP request"))
        }

        let headerByteCount = buffer.distance(from: buffer.startIndex, to: range.lowerBound)
        guard headerByteCount <= Self.maxHeaderBytes else {
            return .failure(ParseFailure(status: 431, reason: "Request Header Fields Too Large", code: "invalid_request", message: "Headers exceed 32 KiB limit"))
        }

        let headerData = buffer.subdata(in: buffer.startIndex..<range.lowerBound)
        var bodyData = buffer.subdata(in: range.upperBound..<buffer.endIndex)

        guard let headerText = String(data: headerData, encoding: .utf8) else {
            return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Headers must be valid UTF-8"))
        }

        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first, !requestLine.isEmpty else {
            return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Missing request line"))
        }

        let requestParts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        guard requestParts.count == 3,
              requestParts[2].hasPrefix("HTTP/1.") else {
            return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Malformed HTTP request line"))
        }

        let method = String(requestParts[0]).uppercased()
        let rawTarget = String(requestParts[1])
        guard rawTarget.hasPrefix("/") else {
            return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Request target must be an origin-form path"))
        }
        let path = String(rawTarget.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0])

        var headers: [String: String] = [:]
        var contentLength: Int?
        for line in lines.dropFirst() {
            guard let colonIndex = line.firstIndex(of: ":") else {
                return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Malformed HTTP header"))
            }
            let name = line[..<colonIndex].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colonIndex)...].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else {
                return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Empty header name"))
            }

            if name == "content-length" {
                guard let parsed = Int(value), parsed >= 0 else {
                    return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Invalid Content-Length header"))
                }
                if let existing = contentLength, existing != parsed {
                    return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Conflicting Content-Length headers"))
                }
                contentLength = parsed
            }
            headers[name] = value
        }

        if let transferEncoding = headers["transfer-encoding"],
           !transferEncoding.trimmingCharacters(in: .whitespaces).isEmpty {
            return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Transfer-Encoding is not supported"))
        }

        let expectedBodyLen = contentLength ?? 0
        if expectedBodyLen > Self.maxBodyBytes || bodyData.count > Self.maxBodyBytes {
            return .failure(ParseFailure(status: 413, reason: "Payload Too Large", code: "payload_too_large", message: "Request body exceeds 1 MiB limit"))
        }

        while bodyData.count < expectedBodyLen {
            let remaining = expectedBodyLen - bodyData.count
            let bytesToRead = min(remaining, readBuf.count)
            let bytesRead = readBuf.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return read(fd, base, bytesToRead)
            }
            if bytesRead == 0 {
                return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Incomplete request body"))
            }
            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    return .failure(ParseFailure(status: 408, reason: "Request Timeout", code: "timeout", message: "Request body timed out"))
                }
                return .failure(ParseFailure(status: 400, reason: "Bad Request", code: "invalid_request", message: "Failed to read request body"))
            }
            bodyData.append(contentsOf: readBuf.prefix(bytesRead))
        }

        if bodyData.count > expectedBodyLen {
            bodyData = bodyData.prefix(expectedBodyLen)
        }

        return .success(ParsedHTTPRequest(method: method, path: path, headers: headers, body: bodyData))
    }

    private func sendEncodableJSON<T: Encodable>(fd: Int32, status: Int, reason: String, payload: T) {
        let body = (try? JSONEncoder().encode(payload)) ?? Data("{\"ok\":false,\"error\":{\"code\":\"internal_error\",\"message\":\"JSON encoding failed\"}}".utf8)
        sendResponse(
            fd: fd,
            status: status,
            reason: reason,
            contentType: "application/json",
            extraHeaders: [],
            body: body
        )
    }

    private func sendJSONError(fd: Int32, status: Int, reason: String, code: String, message: String) {
        let payload = HTTPErrorResponse(ok: false, error: GateErrorPayload(code: code, message: message))
        sendEncodableJSON(fd: fd, status: status, reason: reason, payload: payload)
    }

    private func sendResponse(
        fd: Int32,
        status: Int,
        reason: String,
        contentType: String,
        extraHeaders: [(String, String)],
        body: Data
    ) {
        var headerLines = [
            "HTTP/1.1 \(status) \(reason)",
            "Content-Type: \(contentType)",
            "Content-Length: \(body.count)",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Connection: close",
        ]
        for (name, value) in extraHeaders {
            headerLines.append("\(name): \(value)")
        }
        let headerString = headerLines.joined(separator: "\r\n") + "\r\n\r\n"
        guard let headerData = headerString.data(using: .utf8) else {
            return
        }
        guard Self.writeAll(fd: fd, data: headerData) else {
            return
        }
        if !body.isEmpty {
            _ = Self.writeAll(fd: fd, data: body)
        }
    }

    private static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return false }
            var offset = 0
            while offset < rawBuf.count {
                let written = write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if written > 0 {
                    offset += written
                } else if written < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }

    private static func isAllowedHostHeader(_ rawHost: String) -> Bool {
        let trimmed = rawHost.trimmingCharacters(in: .whitespaces).lowercased()
        guard !trimmed.isEmpty else {
            return false
        }
        let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
        let hostName: String
        if parts.count == 1 {
            hostName = String(parts[0])
        } else if parts.count == 2 {
            hostName = String(parts[0])
            let portText = String(parts[1])
            guard !portText.isEmpty,
                  portText.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let parsedPort = UInt16(portText),
                  parsedPort > 0 else {
                return false
            }
        } else {
            return false
        }

        if hostName == "127.0.0.1" || hostName == "localhost" {
            return true
        }
        if hostName.hasSuffix(".ts.net") && hostName.count > ".ts.net".count {
            let allowedChars = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-.")
            return hostName.unicodeScalars.allSatisfy { allowedChars.contains($0) }
                && !hostName.hasPrefix(".")
                && !hostName.contains("..")
        }
        return false
    }

    private static func extractBearerToken(from authHeader: String?) -> String? {
        guard let raw = authHeader?.trimmingCharacters(in: .whitespaces),
              raw.count > 7,
              raw.prefix(7).lowercased() == "bearer " else {
            return nil
        }
        let token = raw.dropFirst(7).trimmingCharacters(in: .whitespaces)
        guard !token.isEmpty,
              !token.contains(where: { $0.isWhitespace || $0.isNewline }) else {
            return nil
        }
        return token
    }

    private static func binaryContentType(op: String, params: [String: JSONValue], result: JSONValue) -> String {
        switch op {
        case "camera.snap":
            return "image/jpeg"
        case "screen.snap":
            let fmt = result.objectValue?["format"]?.stringValue?.lowercased()
                ?? params["format"]?.stringValue?.lowercased()
            return fmt == "jpeg" ? "image/jpeg" : "image/png"
        case "audio.record":
            return "audio/wav"
        default:
            return "application/octet-stream"
        }
    }

    private static func httpStatus(for code: String) -> (Int, String) {
        switch code {
        case "unauthorized", "interpreter_requires_scoped_token":
            return (401, "Unauthorized")
        case "scope_denied", "permission_denied", "forbidden", "forbidden_by_ceiling", "approval_denied":
            return (403, "Forbidden")
        case "not_found":
            return (404, "Not Found")
        case "invalid_params", "unknown_op", "is_directory", "http_unsupported":
            return (400, "Bad Request")
        case "paused":
            return (503, "Service Unavailable")
        default:
            return (500, "Internal Server Error")
        }
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

private struct ParsedHTTPRequest {
    let method: String
    let path: String
    let headers: [String: String]
    let body: Data
}

private struct ParseFailure: Error {
    let status: Int
    let reason: String
    let code: String
    let message: String
}

private struct HTTPRPCRequest: Decodable {
    let op: String
    let params: [String: JSONValue]?
}

private struct HTTPHealthResponse: Encodable {
    let ok: Bool
    let service: String
    let version: String
    let hostName: String

    enum CodingKeys: String, CodingKey {
        case ok, service, version
        case hostName = "host_name"
    }
}

private struct HTTPSuccessResponse: Encodable {
    let ok: Bool
    let result: JSONValue
}

private struct HTTPErrorResponse: Encodable {
    let ok: Bool
    let error: GateErrorPayload
}

private final class HTTPResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<RouteResult, GateError>?

    func store(_ result: Result<RouteResult, GateError>) {
        lock.lock()
        value = result
        lock.unlock()
    }

    func load() -> Result<RouteResult, GateError>? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private final class HTTPConnection: @unchecked Sendable {
    let id = UUID()
    let fd: Int32

    private let lock = NSLock()
    private var stopping = false
    private var fdClosed = false

    init(fd: Int32) {
        self.fd = fd
    }

    func requestStop() {
        lock.lock()
        defer { lock.unlock() }
        if !stopping && !fdClosed {
            stopping = true
            _ = shutdown(fd, SHUT_RDWR)
        }
    }

    func closeFDOnce() {
        lock.lock()
        if fdClosed {
            lock.unlock()
            return
        }
        stopping = true
        fdClosed = true
        lock.unlock()

        close(fd)
    }
}
