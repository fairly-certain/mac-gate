import AVFoundation
import ApplicationServices
import CoreGraphics
import Darwin
import Foundation

// Standalone external Swift CLI with zero dependency on MacGateCore.
// Compares direct macOS API calls against the same operations via gate.sock (AF_UNIX + SCM_RIGHTS).

private let defaultAppSupport: URL = {
    let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
    return base.appendingPathComponent("mac-gate", isDirectory: true)
}()

@inline(__always)
private func darwinAlign32(_ n: Int) -> Int {
    (n + 3) & ~3
}

@inline(__always)
private func cmsgLen(_ dataLen: Int) -> Int {
    darwinAlign32(MemoryLayout<cmsghdr>.size) + dataLen
}

@inline(__always)
private func cmsgSpace(_ dataLen: Int) -> Int {
    darwinAlign32(MemoryLayout<cmsghdr>.size) + darwinAlign32(dataLen)
}

private struct CLIOptions {
    var filePath: String?
    var socketPath: String
    var noToken: Bool = false
    var expectDirectFileDenied: Bool = false
    var expectAuthMethod: String?
}

private func parseArgs() -> CLIOptions {
    let envSocket = ProcessInfo.processInfo.environment["MAC_GATE_SOCKET"]
    let defaultSocket = (envSocket?.isEmpty == false)
        ? envSocket!
        : defaultAppSupport.appendingPathComponent("gate.sock").path

    var opts = CLIOptions(filePath: nil, socketPath: defaultSocket)
    var i = 1
    let args = CommandLine.arguments
    while i < args.count {
        switch args[i] {
        case "--file":
            i += 1
            guard i < args.count else {
                fputs("ERROR: --file requires a path\n", stderr)
                exit(2)
            }
            opts.filePath = args[i]
        case "--socket":
            i += 1
            guard i < args.count else {
                fputs("ERROR: --socket requires a path\n", stderr)
                exit(2)
            }
            opts.socketPath = args[i]
        case "--no-token":
            opts.noToken = true
        case "--expect-direct-file-denied":
            opts.expectDirectFileDenied = true
        case "--expect-auth-method":
            i += 1
            guard i < args.count else {
                fputs("ERROR: --expect-auth-method requires a value\n", stderr)
                exit(2)
            }
            opts.expectAuthMethod = args[i]
        case "--help", "-h":
            print("""
            Usage: macgate-direct-vs-gate [options]
              --file <path>                 File to test direct open() vs MacGate files.open (SCM_RIGHTS)
              --socket <path>               Override gate.sock path
              --no-token                    Omit bearer token (tests LOCAL_PEERTOKEN Team-ID auth)
              --expect-auth-method <name>   Fail if status.caller.auth_method differs
              --expect-direct-file-denied   Fail if direct open() unexpectedly succeeds
            """)
            exit(0)
        default:
            fputs("ERROR: Unknown argument: \(args[i])\n", stderr)
            exit(2)
        }
        i += 1
    }
    return opts
}

private func loadToken() -> String? {
    if let env = ProcessInfo.processInfo.environment["MAC_GATE_TOKEN"]?.trimmingCharacters(in: .whitespacesAndNewlines),
       !env.isEmpty {
        return env
    }
    let tokenURL = defaultAppSupport.appendingPathComponent("token")
    guard let raw = try? String(contentsOf: tokenURL, encoding: .utf8) else {
        return nil
    }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
}

private enum ClientError: Error, CustomStringConvertible {
    case syscall(String, Int32)
    case protocolError(String)
    case rpc(String, String)

    var description: String {
        switch self {
        case .syscall(let fn, let err):
            return "\(fn) failed: \(String(cString: strerror(err))) (errno=\(err))"
        case .protocolError(let msg):
            return "Protocol error: \(msg)"
        case .rpc(let code, let msg):
            return "RPC error [\(code)]: \(msg)"
        }
    }
}

private final class GateSocketClient {
    private var fd: Int32 = -1
    private var buffer = Data()
    private var nextID: Int = 1
    private let socketPath: String
    private let token: String?

    init(socketPath: String, token: String?) {
        self.socketPath = socketPath
        self.token = token
    }

    deinit {
        close()
    }

    func connect() throws {
        if fd >= 0 { return }
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            throw ClientError.syscall("socket", errno)
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var tv = timeval(tv_sec: 30, tv_usec: 0)
        _ = setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(socketPath.utf8)
        let maxPath = MemoryLayout.size(ofValue: addr.sun_path)
        guard utf8.count < maxPath else {
            Darwin.close(sock)
            throw ClientError.protocolError("Socket path too long: \(socketPath)")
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
            throw ClientError.syscall("connect(\(socketPath))", err)
        }
        fd = sock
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
                    throw ClientError.syscall("send", errno)
                }
                if n == 0 {
                    throw ClientError.protocolError("Socket closed during send")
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
                throw ClientError.syscall("recvmsg", errno)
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

    private func readLineAndFD() throws -> (Data, Int32?) {
        var capturedFD: Int32?
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer.prefix(upTo: nl)
                buffer.removeSubrange(...nl)
                return (Data(line), capturedFD)
            }
            let (chunk, incomingFD) = try recvWithFD()
            if let incomingFD {
                if capturedFD == nil {
                    capturedFD = incomingFD
                } else {
                    Darwin.close(incomingFD)
                }
            }
            if chunk.isEmpty {
                if let capturedFD { Darwin.close(capturedFD) }
                throw ClientError.protocolError("Socket closed before response newline")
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
                throw ClientError.syscall("recv", errno)
            }
            if n == 0 {
                throw ClientError.protocolError("Short binary payload (\(out.count)/\(count))")
            }
            out.append(tmp.assumingMemoryBound(to: UInt8.self), count: n)
        }
        return out
    }

    func request(
        op: String,
        params: [String: Any] = [:],
        expectFD: Bool = false
    ) throws -> ([String: Any], Data, Int32?) {
        try connect()
        let reqID = nextID
        nextID += 1

        var req: [String: Any] = [
            "id": reqID,
            "op": op,
            "params": params
        ]
        if let token, !token.isEmpty {
            req["token"] = token
        }

        var lineData = try JSONSerialization.data(withJSONObject: req, options: [])
        lineData.append(0x0A)
        try sendAll(lineData)

        let (respLine, receivedFD) = try readLineAndFD()
        guard let obj = try JSONSerialization.jsonObject(with: respLine) as? [String: Any] else {
            if let receivedFD { Darwin.close(receivedFD) }
            throw ClientError.protocolError("Response is not a JSON object")
        }

        let ok = obj["ok"] as? Bool ?? false
        if !ok {
            if let receivedFD { Darwin.close(receivedFD) }
            let errObj = obj["error"] as? [String: Any]
            let code = errObj?["code"] as? String ?? "rpc_error"
            let message = errObj?["message"] as? String ?? "Unknown error"
            throw ClientError.rpc(code, message)
        }

        let binaryLen = obj["binary_len"] as? Int ?? 0
        let binaryData = binaryLen > 0 ? try readExact(binaryLen) : Data()

        let hasFD = obj["has_fd"] as? Bool ?? false
        if expectFD && !hasFD {
            if let receivedFD { Darwin.close(receivedFD) }
            throw ClientError.protocolError("Expected has_fd=true for \(op)")
        }
        if hasFD && receivedFD == nil {
            throw ClientError.protocolError("Server reported has_fd=true for \(op), but no FD arrived")
        }
        if !hasFD, let receivedFD {
            Darwin.close(receivedFD)
            return (obj, binaryData, nil)
        }
        return (obj, binaryData, receivedFD)
    }
}

private func elapsedMs(since start: UInt64) -> Double {
    let now = DispatchTime.now().uptimeNanoseconds
    return Double(now &- start) / 1_000_000.0
}

private func readAllFromFD(_ fd: Int32) throws -> (stat, Data) {
    var st = stat()
    guard Darwin.fstat(fd, &st) == 0 else {
        throw ClientError.syscall("fstat", errno)
    }
    _ = Darwin.lseek(fd, 0, SEEK_SET)

    var out = Data()
    let chunkSize = 65536
    let buf = UnsafeMutableRawPointer.allocate(byteCount: chunkSize, alignment: 1)
    defer { buf.deallocate() }

    while true {
        let n = Darwin.read(fd, buf, chunkSize)
        if n < 0 {
            if errno == EINTR { continue }
            throw ClientError.syscall("read(passed_fd)", errno)
        }
        if n == 0 { break }
        out.append(buf.assumingMemoryBound(to: UInt8.self), count: n)
    }
    return (st, out)
}

private func checkDirectCamera() -> String {
    let status = AVCaptureDevice.authorizationStatus(for: .video)
    switch status {
    case .authorized:
        if let dev = AVCaptureDevice.default(for: .video) {
            do {
                _ = try AVCaptureDeviceInput(device: dev)
                return "authorized (\(dev.localizedName))"
            } catch {
                return "authorized, open failed: \(error.localizedDescription)"
            }
        }
        return "authorized, no device"
    case .denied:
        return "denied"
    case .restricted:
        return "restricted"
    case .notDetermined:
        return "not_determined"
    @unknown default:
        return "unknown"
    }
}

private struct ComparisonRow {
    let capability: String
    let direct: String
    let viaGate: String
    let latency: String
}

private func pad(_ text: String, to width: Int) -> String {
    if text.count >= width { return text }
    return text + String(repeating: " ", count: width - text.count)
}

// MARK: - Main

private let opts = parseArgs()

let cleanupURL: URL?
let targetFile: String
if let explicit = opts.filePath {
    targetFile = (explicit as NSString).expandingTildeInPath
    cleanupURL = nil
} else {
    let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("macgate-direct-vs-gate-\(UUID().uuidString).txt")
    try "MacGate DirectVsGateTest payload\n".data(using: .utf8)!.write(to: url)
    targetFile = url.path
    cleanupURL = url
}

defer {
    if let cleanupURL {
        try? FileManager.default.removeItem(at: cleanupURL)
    }
}

// Part 1: Direct macOS calls from this process
let directCamera = checkDirectCamera()
let directScreen = CGPreflightScreenCaptureAccess() ? "granted" : "denied"
let directAX = AXIsProcessTrusted() ? "granted" : "denied"

let directFileResult: String
var directFileErrno: Int32 = 0
let rawFD = Darwin.open(targetFile, O_RDONLY)
if rawFD >= 0 {
    var st = stat()
    let fstatRC = Darwin.fstat(rawFD, &st)
    Darwin.close(rawFD)
    directFileResult = fstatRC == 0 ? "opened (\(st.st_size) bytes)" : "opened (fstat failed)"
} else {
    directFileErrno = errno
    let errName: String
    switch directFileErrno {
    case EPERM: errName = "EPERM"
    case EACCES: errName = "EACCES"
    case ENOENT: errName = "ENOENT"
    default: errName = "errno=\(directFileErrno)"
    }
    directFileResult = "denied (\(errName))"
}

// Part 2: Same operations via MacGate (gate.sock)
let token = opts.noToken ? nil : loadToken()
private let client = GateSocketClient(socketPath: opts.socketPath, token: token)
defer { client.close() }

private var rows: [ComparisonRow] = []
var failed = false
var authSummary = "unknown"

do {
    let t0 = DispatchTime.now().uptimeNanoseconds
    let (env, _, _) = try client.request(op: "status")
    let ms = elapsedMs(since: t0)
    let res = env["result"] as? [String: Any]
    let caller = res?["caller"] as? [String: Any]
    let method = caller?["auth_method"] as? String ?? "unknown"
    let teamID = caller?["team_id"] as? String ?? "none"
    let pid = caller?["pid"] as? Int ?? -1
    authSummary = "auth_method=\(method), team_id=\(teamID), pid=\(pid)"
    rows.append(ComparisonRow(
        capability: "Auth / Status",
        direct: opts.noToken ? "no token sent" : "token sent",
        viaGate: "\(method) (team=\(teamID))",
        latency: String(format: "%.1f ms", ms)
    ))
    if let expected = opts.expectAuthMethod, method != expected {
        fputs("FAIL: Expected auth_method=\(expected), got \(method)\n", stderr)
        failed = true
    }
} catch {
    rows.append(ComparisonRow(capability: "Auth / Status", direct: "-", viaGate: "FAIL: \(error)", latency: "-"))
    failed = true
}

do {
    let t0 = DispatchTime.now().uptimeNanoseconds
    let (env, jpeg, _) = try client.request(op: "camera.snap")
    let ms = elapsedMs(since: t0)
    let validJPEG = jpeg.count > 100 && jpeg[0] == 0xFF && jpeg[1] == 0xD8
    let res = env["result"] as? [String: Any]
    let w = res?["width"] as? Int ?? 0
    let h = res?["height"] as? Int ?? 0
    if !validJPEG {
        rows.append(ComparisonRow(capability: "Camera", direct: directCamera, viaGate: "FAIL: invalid JPEG (\(jpeg.count) B)", latency: String(format: "%.1f ms", ms)))
        failed = true
    } else {
        rows.append(ComparisonRow(capability: "Camera", direct: directCamera, viaGate: "JPEG \(w)x\(h) (\(jpeg.count) B)", latency: String(format: "%.1f ms", ms)))
    }
} catch {
    rows.append(ComparisonRow(capability: "Camera", direct: directCamera, viaGate: "FAIL: \(error)", latency: "-"))
    failed = true
}

do {
    let t0 = DispatchTime.now().uptimeNanoseconds
    let (env, png, _) = try client.request(op: "screen.snap", params: ["format": "png"])
    let ms = elapsedMs(since: t0)
    let validPNG = png.count > 100 && png[0] == 0x89 && png[1] == 0x50 && png[2] == 0x4E && png[3] == 0x47
    let res = env["result"] as? [String: Any]
    let w = res?["width"] as? Int ?? 0
    let h = res?["height"] as? Int ?? 0
    if !validPNG {
        rows.append(ComparisonRow(capability: "Screen", direct: directScreen, viaGate: "FAIL: invalid PNG (\(png.count) B)", latency: String(format: "%.1f ms", ms)))
        failed = true
    } else {
        rows.append(ComparisonRow(capability: "Screen", direct: directScreen, viaGate: "PNG \(w)x\(h) (\(png.count) B)", latency: String(format: "%.1f ms", ms)))
    }
} catch {
    rows.append(ComparisonRow(capability: "Screen", direct: directScreen, viaGate: "FAIL: \(error)", latency: "-"))
    failed = true
}

do {
    let t0 = DispatchTime.now().uptimeNanoseconds
    let (env, _, _) = try client.request(op: "ax.focused")
    let ms = elapsedMs(since: t0)
    let res = env["result"] as? [String: Any]
    let app = (res?["app"] as? [String: Any]) ?? (res?["frontmost_app"] as? [String: Any])
    let name = (app?["name"] as? String) ?? (res?["app_name"] as? String) ?? "<unknown>"
    rows.append(ComparisonRow(capability: "Accessibility", direct: directAX, viaGate: "frontmost: \(name)", latency: String(format: "%.1f ms", ms)))
} catch {
    rows.append(ComparisonRow(capability: "Accessibility", direct: directAX, viaGate: "FAIL: \(error)", latency: "-"))
    failed = true
}

do {
    let t0 = DispatchTime.now().uptimeNanoseconds
    let (_, _, passedFD) = try client.request(op: "files.open", params: ["path": targetFile, "mode": "r"], expectFD: true)
    guard let fd = passedFD else {
        throw ClientError.protocolError("No FD returned for files.open")
    }
    defer { Darwin.close(fd) }
    let (st, data) = try readAllFromFD(fd)
    let ms = elapsedMs(since: t0)

    let isReg = (st.st_mode & S_IFMT) == S_IFREG
    if isReg && Int64(data.count) != st.st_size {
        rows.append(ComparisonRow(
            capability: "File FD-pass",
            direct: directFileResult,
            viaGate: "FAIL: short read \(data.count)/\(st.st_size)",
            latency: String(format: "%.1f ms", ms)
        ))
        failed = true
    } else {
        rows.append(ComparisonRow(
            capability: "File FD-pass",
            direct: directFileResult,
            viaGate: "FD read \(data.count) B (ino=\(st.st_ino))",
            latency: String(format: "%.1f ms", ms)
        ))
    }
} catch {
    rows.append(ComparisonRow(capability: "File FD-pass", direct: directFileResult, viaGate: "FAIL: \(error)", latency: "-"))
    failed = true
}

if opts.expectDirectFileDenied && rawFD >= 0 {
    fputs("FAIL: --expect-direct-file-denied set, but direct open(\(targetFile)) succeeded!\n", stderr)
    failed = true
} else if opts.expectDirectFileDenied && directFileErrno != EPERM && directFileErrno != EACCES {
    fputs("FAIL: --expect-direct-file-denied expected EPERM/EACCES, got errno=\(directFileErrno)\n", stderr)
    failed = true
}

print("=== DirectVsGateTest (\(authSummary)) ===")
print("Target file: \(targetFile)")
let wCap = max(12, rows.map(\.capability.count).max() ?? 12)
let wDir = max(10, rows.map(\.direct.count).max() ?? 10)
let wGate = max(12, rows.map(\.viaGate.count).max() ?? 12)
let wLat = max(8, rows.map(\.latency.count).max() ?? 8)

print("\(pad("Capability", to: wCap)) | \(pad("Direct", to: wDir)) | \(pad("Via MacGate", to: wGate)) | \(pad("Latency", to: wLat))")
print("\(String(repeating: "-", count: wCap))-+-" + "\(String(repeating: "-", count: wDir))-+-" + "\(String(repeating: "-", count: wGate))-+-" + "\(String(repeating: "-", count: wLat))")
for row in rows {
    print("\(pad(row.capability, to: wCap)) | \(pad(row.direct, to: wDir)) | \(pad(row.viaGate, to: wGate)) | \(pad(row.latency, to: wLat))")
}

if failed {
    fputs("\nFAIL: DirectVsGateTest reported failures.\n", stderr)
    exit(1)
}
print("\nPASS: DirectVsGateTest succeeded.")
