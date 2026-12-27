import Darwin
import Foundation

public typealias RequestHandler = @Sendable (
    _ request: GateRequest,
    _ caller: CallerIdentity,
    _ eventWriter: StreamEventWriter
) async -> Result<RouteResult, GateError>

public final class SocketServer: @unchecked Sendable {
    private static let maxRequestLineBytes = 65_536
    private static let readBufferSize = 8_192

    // Darwin <sys/socket.h>:
    //   #define __DARWIN_ALIGNBYTES32 (sizeof(__uint32_t) - 1)
    //   #define __DARWIN_ALIGN32(p)   (((p) + __DARWIN_ALIGNBYTES32) & ~__DARWIN_ALIGNBYTES32)
    //   #define CMSG_SPACE(l)         (__DARWIN_ALIGN32(sizeof(struct cmsghdr)) + __DARWIN_ALIGN32(l))
    //   #define CMSG_LEN(l)           (__DARWIN_ALIGN32(sizeof(struct cmsghdr)) + (l))
    @inline(__always)
    private static func darwinAlign32(_ size: Int) -> Int {
        let alignBytes = MemoryLayout<UInt32>.size - 1
        return (size + alignBytes) & ~alignBytes
    }

    private static let cmsgHeaderAlignedSize = darwinAlign32(MemoryLayout<cmsghdr>.size)
    private static let cmsgSpaceInt32 = cmsgHeaderAlignedSize + darwinAlign32(MemoryLayout<Int32>.size)
    private static let cmsgLenInt32 = cmsgHeaderAlignedSize + MemoryLayout<Int32>.size

    private let socketPath: String
    private let authenticator: PeerAuthenticator
    private let handler: RequestHandler

    private let acceptQueue = DispatchQueue(label: "mac-gate.socket.accept", qos: .userInitiated)
    private let clientsQueue = DispatchQueue(
        label: "mac-gate.socket.clients",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private let stateLock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false
    private var connections: [UUID: ClientConnection] = [:]

    public init(
        socketPath: String = MacGatePaths.socketPath,
        authenticator: PeerAuthenticator,
        handler: @escaping RequestHandler
    ) {
        self.socketPath = socketPath
        self.authenticator = authenticator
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

        let parentURL = URL(fileURLWithPath: socketPath).deletingLastPathComponent()
        try PeerAuthenticator.ensurePrivateDirectory(at: parentURL)

        if unlink(socketPath) != 0 && errno != ENOENT {
            throw PeerAuthenticator.posixError(errno, message: "unlink(\(socketPath)) failed")
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw PeerAuthenticator.posixError(errno, message: "socket(AF_UNIX) failed")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let pathBytes = Array(socketPath.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxSunPath else {
            close(fd)
            throw NSError(
                domain: "MacGate.SocketServer",
                code: Int(ENAMETOOLONG),
                userInfo: [NSLocalizedDescriptionKey: "Socket path exceeds \(maxSunPath - 1) bytes: \(socketPath)"]
            )
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { sunPathBuf in
            sunPathBuf.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in pathBytes.enumerated() {
                sunPathBuf[index] = byte
            }
        }

        let bindStatus = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindStatus == 0 else {
            let err = errno
            close(fd)
            throw PeerAuthenticator.posixError(err, message: "bind(\(socketPath)) failed")
        }

        do {
            try PeerAuthenticator.ensureMode(0o600, at: socketPath)
        } catch {
            close(fd)
            _ = unlink(socketPath)
            throw error
        }

        guard listen(fd, 64) == 0 else {
            let err = errno
            close(fd)
            _ = unlink(socketPath)
            throw PeerAuthenticator.posixError(err, message: "listen(\(socketPath)) failed")
        }

        stateLock.lock()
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
        let fd = listenFD
        listenFD = -1
        let activeConnections = Array(connections.values)
        connections.removeAll()
        stateLock.unlock()

        if fd >= 0 {
            _ = shutdown(fd, SHUT_RDWR)
            close(fd)
        }
        _ = unlink(socketPath)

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

            var noSigPipe: Int32 = 1
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                &noSigPipe,
                socklen_t(MemoryLayout<Int32>.size)
            )

            let caller = authenticator.inspectPeer(fd: clientFD)
            let connection = ClientConnection(fd: clientFD)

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
                self.handleClient(connection: connection, caller: caller)
            }
        }
    }

    private func removeConnection(_ id: UUID) {
        stateLock.lock()
        connections.removeValue(forKey: id)
        stateLock.unlock()
    }

    private func handleClient(connection: ClientConnection, caller: CallerIdentity) {
        defer {
            connection.stopStreamOnce()
            removeConnection(connection.id)
            connection.closeFDOnce()
        }

        var lineBuffer = Data()
        lineBuffer.reserveCapacity(1024)
        var readBuf = [UInt8](repeating: 0, count: Self.readBufferSize)

        let decoder = JSONDecoder()

        while !connection.isStopping {
            let bytesRead = readBuf.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return read(connection.fd, base, rawBuf.count)
            }

            if bytesRead == 0 {
                break
            }
            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                break
            }

            lineBuffer.append(contentsOf: readBuf.prefix(bytesRead))

            var shouldClose = false
            while let newlineIndex = lineBuffer.firstIndex(of: 0x0A) {
                let lineData = lineBuffer.subdata(in: lineBuffer.startIndex..<newlineIndex)
                lineBuffer.removeSubrange(lineBuffer.startIndex...newlineIndex)

                if lineData.count > Self.maxRequestLineBytes {
                    _ = connection.sendResponse(
                        envelope: GateResponseEnvelope(
                            id: nil,
                            ok: false,
                            error: GateErrorPayload(
                                code: "invalid_request",
                                message: "Request line exceeds \(Self.maxRequestLineBytes) bytes"
                            )
                        )
                    )
                    shouldClose = true
                    break
                }

                if lineData.isEmpty {
                    continue
                }

                let request: GateRequest
                do {
                    request = try decoder.decode(GateRequest.self, from: lineData)
                } catch {
                    let ok = connection.sendResponse(
                        envelope: GateResponseEnvelope(
                            id: nil,
                            ok: false,
                            error: GateErrorPayload(
                                code: "invalid_request",
                                message: "Invalid JSON request: \(error.localizedDescription)"
                            )
                        )
                    )
                    if !ok {
                        shouldClose = true
                        break
                    }
                    continue
                }

                if request.op == "stream.stop" {
                    connection.stopStreamOnce()
                    let ok = connection.sendResponse(
                        envelope: GateResponseEnvelope(
                            id: request.id,
                            ok: true,
                            result: .object(["stopped": .bool(true)])
                        )
                    )
                    if !ok {
                        shouldClose = true
                        break
                    }
                    continue
                }

                let eventGate = RequestEventGate(connection: connection)
                let eventWriter = StreamEventWriter(
                    sendLine: { line in
                        eventGate.send(line)
                    },
                    abortHandler: { eventLine in
                        eventGate.discard()
                        connection.abortStreamAndClose(eventLine: eventLine)
                    }
                )

                let result = invokeHandler(request: request, caller: caller, eventWriter: eventWriter)

                switch result {
                case .success(let routeResult):
                    if let stream = routeResult.stream {
                        connection.replaceStream(stream)
                    }

                    let hasFD = routeResult.fdToTransfer != nil
                    let payload = hasFD ? nil : routeResult.binaryPayload
                    let binaryLen = payload?.count ?? 0

                    let envelope = GateResponseEnvelope(
                        id: request.id,
                        ok: true,
                        result: routeResult.result,
                        error: nil,
                        binaryLen: binaryLen,
                        hasFD: hasFD
                    )

                    let sent = connection.sendResponseAndFlushGate(
                        envelope: envelope,
                        fdToTransfer: routeResult.fdToTransfer,
                        closeFDAfterSend: routeResult.closeFDAfterSend,
                        binaryPayload: payload,
                        gate: eventGate
                    )
                    if !sent {
                        if routeResult.stream != nil {
                            connection.stopStreamOnce()
                        }
                        shouldClose = true
                        break
                    }

                case .failure(let gateError):
                    eventGate.discard()
                    let sent = connection.sendResponse(
                        envelope: GateResponseEnvelope(
                            id: request.id,
                            ok: false,
                            error: GateErrorPayload(code: gateError.code, message: gateError.message)
                        )
                    )
                    if !sent {
                        shouldClose = true
                        break
                    }
                }
            }

            if shouldClose {
                break
            }

            if lineBuffer.count > Self.maxRequestLineBytes {
                _ = connection.sendResponse(
                    envelope: GateResponseEnvelope(
                        id: nil,
                        ok: false,
                        error: GateErrorPayload(
                            code: "invalid_request",
                            message: "Request line exceeds \(Self.maxRequestLineBytes) bytes"
                        )
                    )
                )
                break
            }
        }
    }

    private func invokeHandler(
        request: GateRequest,
        caller: CallerIdentity,
        eventWriter: StreamEventWriter
    ) -> Result<RouteResult, GateError> {
        let box = ResultBox()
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

    fileprivate static func writeAllLocked(fd: Int32, data: Data, startOffset: Int = 0) -> Bool {
        guard startOffset <= data.count else { return false }
        if startOffset == data.count { return true }
        return data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return false }
            var offset = startOffset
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

    fileprivate static func sendMessageWithFDLocked(
        fd: Int32,
        headerLine: Data,
        fdToTransfer: Int32,
        closeFDAfterSend: Bool
    ) -> Bool {
        defer {
            if closeFDAfterSend {
                close(fdToTransfer)
            }
        }

        guard !headerLine.isEmpty else {
            return false
        }

        let ctrlBuf = UnsafeMutableRawBufferPointer.allocate(
            byteCount: cmsgSpaceInt32,
            alignment: MemoryLayout<cmsghdr>.alignment
        )
        defer { ctrlBuf.deallocate() }
        ctrlBuf.initializeMemory(as: UInt8.self, repeating: 0)

        let cmsg = cmsghdr(
            cmsg_len: socklen_t(cmsgLenInt32),
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS
        )
        ctrlBuf.storeBytes(of: cmsg, toByteOffset: 0, as: cmsghdr.self)
        ctrlBuf.storeBytes(of: fdToTransfer, toByteOffset: cmsgHeaderAlignedSize, as: Int32.self)

        var mutableHeader = headerLine
        let sentCount: Int = mutableHeader.withUnsafeMutableBytes { dataBuf in
            var iov = iovec(
                iov_base: dataBuf.baseAddress,
                iov_len: dataBuf.count
            )
            return withUnsafeMutablePointer(to: &iov) { iovPtr in
                var msg = msghdr()
                msg.msg_iov = iovPtr
                msg.msg_iovlen = 1
                msg.msg_control = ctrlBuf.baseAddress
                msg.msg_controllen = socklen_t(cmsgSpaceInt32)

                while true {
                    let result = sendmsg(fd, &msg, 0)
                    if result < 0 && errno == EINTR {
                        continue
                    }
                    return result
                }
            }
        }

        guard sentCount > 0 else {
            return false
        }
        if sentCount < headerLine.count {
            return writeAllLocked(fd: fd, data: headerLine, startOffset: sentCount)
        }
        return true
    }
}

private final class ResultBox: @unchecked Sendable {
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

final class ClientConnection: @unchecked Sendable {
    private static let maxPendingEvents = 8
    private static let maxConsecutiveDrops = 120

    let id = UUID()
    let fd: Int32

    private let writeLock = NSLock()
    private let stateLock = NSLock()
    private let eventLock = NSLock()
    private let eventQueue: DispatchQueue
    private var stopping = false
    private var fdClosed = false
    private var activeStream: StreamAttachment?
    private var eventPending: [(generation: UInt64, data: Data)] = []
    private var eventGeneration: UInt64 = 0
    private var consecutiveDrops = 0
    private var drainScheduled = false
    private var eventsDead = false

    init(fd: Int32) {
        self.fd = fd
        var sndTimeout = timeval(tv_sec: 2, tv_usec: 0)
        _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &sndTimeout,
            socklen_t(MemoryLayout<timeval>.size)
        )
        self.eventQueue = DispatchQueue(label: "com.macgate.socket.events.\(fd)", qos: .userInitiated)
    }

    var isStopping: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopping
    }

    var isEventsDead: Bool {
        eventLock.lock()
        defer { eventLock.unlock() }
        return eventsDead
    }

    func requestStop() {
        stateLock.lock()
        let alreadyStopping = stopping
        stopping = true
        if !alreadyStopping && !fdClosed {
            _ = shutdown(fd, SHUT_RDWR)
        }
        stateLock.unlock()

        eventLock.lock()
        eventsDead = true
        eventGeneration &+= 1
        eventPending.removeAll()
        eventLock.unlock()

        stopStreamOnce()
    }

    func replaceStream(_ stream: StreamAttachment) {
        stateLock.lock()
        if stopping {
            stateLock.unlock()
            stream.stop()
            return
        }
        let previous = activeStream
        activeStream = stream
        stateLock.unlock()

        previous?.stop()
        invalidateStreamEvents()
    }

    func stopStreamOnce() {
        stateLock.lock()
        let stream = activeStream
        activeStream = nil
        stateLock.unlock()

        stream?.stop()
        invalidateStreamEvents()
    }

    /// Emits a terminal abort event (best-effort) and shuts down the peer socket without
    /// recursively calling `activeStream.stop()`. Lock order matches `drainEvents()`/`closeFDOnce()`.
    func abortStreamAndClose(eventLine: Data?) {
        stateLock.lock()
        stopping = true
        activeStream = nil
        stateLock.unlock()

        writeLock.lock()
        defer { writeLock.unlock() }

        eventLock.lock()
        eventsDead = true
        eventGeneration &+= 1
        eventPending.removeAll()
        eventLock.unlock()

        stateLock.lock()
        let alreadyClosed = fdClosed
        stateLock.unlock()
        guard !alreadyClosed else { return }

        if let eventLine, !eventLine.isEmpty {
            _ = SocketServer.writeAllLocked(fd: fd, data: eventLine)
        }
        _ = shutdown(fd, SHUT_RDWR)
    }

    func currentEventGeneration() -> UInt64 {
        eventLock.lock()
        defer { eventLock.unlock() }
        return eventGeneration
    }

    func invalidateStreamEvents() {
        eventLock.lock()
        eventGeneration &+= 1
        eventPending.removeAll()
        consecutiveDrops = 0
        eventLock.unlock()
    }

    func closeFDOnce() {
        stateLock.lock()
        if fdClosed {
            stateLock.unlock()
            return
        }
        stopping = true
        stateLock.unlock()

        eventLock.lock()
        eventsDead = true
        eventGeneration &+= 1
        eventPending.removeAll()
        eventLock.unlock()

        writeLock.lock()
        defer { writeLock.unlock() }

        stateLock.lock()
        if fdClosed {
            stateLock.unlock()
            return
        }
        fdClosed = true
        close(fd)
        stateLock.unlock()
    }

    func sendResponse(
        envelope: GateResponseEnvelope,
        fdToTransfer: Int32? = nil,
        closeFDAfterSend: Bool = true,
        binaryPayload: Data? = nil
    ) -> Bool {
        guard let line = encodeEnvelopeLine(envelope) else {
            if let fdToTransfer, closeFDAfterSend {
                close(fdToTransfer)
            }
            return false
        }

        writeLock.lock()
        defer { writeLock.unlock() }
        return sendLocked(
            line: line,
            fdToTransfer: fdToTransfer,
            closeFDAfterSend: closeFDAfterSend,
            binaryPayload: binaryPayload
        )
    }

    fileprivate func sendResponseAndFlushGate(
        envelope: GateResponseEnvelope,
        fdToTransfer: Int32?,
        closeFDAfterSend: Bool,
        binaryPayload: Data?,
        gate: RequestEventGate
    ) -> Bool {
        guard let line = encodeEnvelopeLine(envelope) else {
            if let fdToTransfer, closeFDAfterSend {
                close(fdToTransfer)
            }
            gate.discard()
            return false
        }

        writeLock.lock()
        defer { writeLock.unlock() }

        let ok = sendLocked(
            line: line,
            fdToTransfer: fdToTransfer,
            closeFDAfterSend: closeFDAfterSend,
            binaryPayload: binaryPayload
        )
        if !ok {
            gate.discard()
            return false
        }
        gate.arm(generation: currentEventGeneration())
        return true
    }

    func sendEvent(_ line: Data, generation: UInt64) -> Bool {
        var shouldStop = false
        let accepted = enqueueEventsLocked([line], generation: generation, shouldStop: &shouldStop)
        if shouldStop {
            requestStop()
        }
        return accepted
    }

    /// Enqueues a batch of pre-buffered events without calling `requestStop()` while the caller
    /// holds its own lock; returns `true` if the caller must call `requestStop()` after unlocking.
    fileprivate func enqueueEventsDeferredStop(_ lines: [Data], generation: UInt64) -> Bool {
        var shouldStop = false
        _ = enqueueEventsLocked(lines, generation: generation, shouldStop: &shouldStop)
        return shouldStop
    }

    private func enqueueEventsLocked(
        _ lines: [Data],
        generation: UInt64,
        shouldStop: inout Bool
    ) -> Bool {
        eventLock.lock()
        if eventsDead || generation != eventGeneration {
            eventLock.unlock()
            return false
        }
        if isStopping {
            eventsDead = true
            eventPending.removeAll()
            eventLock.unlock()
            return false
        }

        for line in lines {
            if eventPending.count >= Self.maxPendingEvents {
                eventPending.removeFirst()
                consecutiveDrops += 1
                if consecutiveDrops >= Self.maxConsecutiveDrops {
                    eventsDead = true
                    eventPending.removeAll()
                    eventLock.unlock()
                    shouldStop = true
                    return false
                }
            }
            eventPending.append((generation: generation, data: line))
        }

        if !eventPending.isEmpty && !drainScheduled {
            drainScheduled = true
            eventQueue.async { [weak self] in
                self?.drainEvents()
            }
        }
        eventLock.unlock()
        return true
    }

    private func drainEvents() {
        while true {
            eventLock.lock()
            if eventsDead || eventPending.isEmpty {
                drainScheduled = false
                eventLock.unlock()
                return
            }
            let item = eventPending.removeFirst()
            let currentGen = eventGeneration
            eventLock.unlock()

            if item.generation != currentGen {
                continue
            }

            if isStopping {
                eventLock.lock()
                eventsDead = true
                eventPending.removeAll()
                drainScheduled = false
                eventLock.unlock()
                return
            }

            writeLock.lock()
            eventLock.lock()
            let stillValid = !eventsDead && item.generation == eventGeneration
            eventLock.unlock()

            let ok: Bool
            if !stillValid {
                writeLock.unlock()
                continue
            }
            if isStopping {
                ok = false
            } else {
                ok = SocketServer.writeAllLocked(fd: fd, data: item.data)
            }
            writeLock.unlock()

            if !ok {
                eventLock.lock()
                eventsDead = true
                eventPending.removeAll()
                drainScheduled = false
                eventLock.unlock()
                requestStop()
                return
            }

            eventLock.lock()
            consecutiveDrops = 0
            eventLock.unlock()
        }
    }

    private func sendLocked(
        line: Data,
        fdToTransfer: Int32?,
        closeFDAfterSend: Bool,
        binaryPayload: Data?
    ) -> Bool {
        if let fdToTransfer {
            return SocketServer.sendMessageWithFDLocked(
                fd: fd,
                headerLine: line,
                fdToTransfer: fdToTransfer,
                closeFDAfterSend: closeFDAfterSend
            )
        }
        guard SocketServer.writeAllLocked(fd: fd, data: line) else {
            return false
        }
        if let binaryPayload, !binaryPayload.isEmpty {
            return SocketServer.writeAllLocked(fd: fd, data: binaryPayload)
        }
        return true
    }

    private func encodeEnvelopeLine(_ envelope: GateResponseEnvelope) -> Data? {
        guard var data = try? JSONEncoder().encode(envelope) else {
            return nil
        }
        data.append(0x0A)
        return data
    }
}

/// Buffers any stream events emitted before the initial response header line is written,
/// guaranteeing the client receives the `has_fd: true` response before any frame event.
private final class RequestEventGate: @unchecked Sendable {
    private static let maxBufferedEvents = 8

    private enum State {
        case buffering
        case open
        case discarded
    }

    private weak var connection: ClientConnection?
    private let lock = NSLock()
    private var state: State = .buffering
    private var armedGeneration: UInt64 = 0
    private var pending: [Data] = []

    init(connection: ClientConnection) {
        self.connection = connection
    }

    func send(_ line: Data) -> Bool {
        lock.lock()
        switch state {
        case .buffering:
            if connection?.isEventsDead ?? true {
                state = .discarded
                pending.removeAll()
                lock.unlock()
                return false
            }
            if pending.count >= Self.maxBufferedEvents {
                pending.removeFirst()
            }
            pending.append(line)
            lock.unlock()
            return true
        case .open:
            let conn = connection
            let gen = armedGeneration
            lock.unlock()
            return conn?.sendEvent(line, generation: gen) ?? false
        case .discarded:
            lock.unlock()
            return false
        }
    }

    func arm(generation: UInt64) {
        var shouldStop = false
        var connToStop: ClientConnection?

        lock.lock()
        guard state == .buffering else {
            lock.unlock()
            return
        }
        state = .open
        armedGeneration = generation
        let items = pending
        pending.removeAll()
        if !items.isEmpty, let conn = connection {
            shouldStop = conn.enqueueEventsDeferredStop(items, generation: generation)
            if shouldStop {
                connToStop = conn
            }
        }
        lock.unlock()

        if shouldStop {
            connToStop?.requestStop()
        }
    }

    func discard() {
        lock.lock()
        state = .discarded
        pending.removeAll()
        lock.unlock()
    }
}
