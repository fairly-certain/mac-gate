import AVFoundation
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import ImageIO
import UniformTypeIdentifiers

public final class CameraProvider: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    private struct RawFrame: Sendable {
        let data: Data
        let width: Int
        let height: Int
        let bytesPerRow: Int
        let captureStartNs: UInt64
    }

    private final class CameraSubscriber: @unchecked Sendable {
        let id: String
        let ring: ShmRingBuffer
        let writer: StreamEventWriter
        let minFrameIntervalNs: UInt64
        var lastEmitNs: UInt64 = 0
        private let stopLock = NSLock()
        private var _stopped: Bool = false

        var stopped: Bool {
            get { stopLock.withLock { _stopped } }
            set { stopLock.withLock { _stopped = newValue } }
        }

        init(id: String, ring: ShmRingBuffer, writer: StreamEventWriter, minFrameIntervalNs: UInt64) {
            self.id = id
            self.ring = ring
            self.writer = writer
            self.minFrameIntervalNs = minFrameIntervalNs
        }
    }

    private final class SnapshotWaiter: @unchecked Sendable {
        let id: UUID
        let skipUntilFrame: Int
        let settleDeadlineNs: UInt64
        var continuation: CheckedContinuation<RawFrame, Error>?

        init(
            id: UUID = UUID(),
            skipUntilFrame: Int,
            settleDeadlineNs: UInt64,
            continuation: CheckedContinuation<RawFrame, Error>
        ) {
            self.id = id
            self.skipUntilFrame = skipUntilFrame
            self.settleDeadlineNs = settleDeadlineNs
            self.continuation = continuation
        }
    }

    private final class FirstFrameWaiter: @unchecked Sendable {
        let id: UUID
        var continuation: CheckedContinuation<RawFrame, Error>?

        init(id: UUID = UUID(), continuation: CheckedContinuation<RawFrame, Error>) {
            self.id = id
            self.continuation = continuation
        }
    }

    private let lock = NSLock()
    private let sessionQueue = DispatchQueue(label: "com.macgate.camera.session", qos: .userInteractive)
    private let outputQueue = DispatchQueue(label: "com.macgate.camera.output", qos: .userInteractive)

    private var session: AVCaptureSession?
    private var activeDeviceID: String?
    private var activeDeviceName: String = ""
    private var framesReceivedOnSession: Int = 0
    private var pendingOperations: Int = 0
    private var subscribers: [String: CameraSubscriber] = [:]
    private var snapshotWaiters: [SnapshotWaiter] = []
    private var firstFrameWaiters: [FirstFrameWaiter] = []

    public override init() {
        super.init()
    }

    public var activeStreamCount: Int {
        lock.withLock { subscribers.count }
    }

    public func permissionStatus() -> PermissionStatus {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            return .granted
        case .denied:
            return .denied
        case .notDetermined:
            return .notDetermined
        case .restricted:
            return .restricted
        @unknown default:
            return .unknown
        }
    }

    public func requestPermission() async -> Bool {
        await AVCaptureDevice.requestAccess(for: .video)
    }

    public func listDevices() -> JSONValue {
        let devices = discoverVideoDevices()
        let items: [JSONValue] = devices.map { device in
            .object([
                "id": .string(device.uniqueID),
                "name": .string(device.localizedName),
                "model_id": .string(device.modelID),
                "position": .string(positionString(device.position))
            ])
        }
        return .array(items)
    }

    public func captureSnapshot(
        deviceID: String?,
        quality: Double
    ) async throws -> (jpeg: Data, width: Int, height: Int, deviceName: String, captureMs: Double) {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Camera permission is not granted")
        }

        let clampedQuality = min(max(quality, 0.1), 1.0)
        let startNs = MonotonicClock.uptimeNanoseconds()

        lock.withLock { pendingOperations += 1 }
        var releasedPending = false
        defer {
            if !releasedPending {
                lock.withLock { pendingOperations -= 1 }
                scheduleStopIfIdle()
            }
        }

        let (alreadyRunning, deviceName) = try await ensureSessionRunning(
            requestedDeviceID: deviceID,
            preferredWidth: nil,
            preferredFPS: nil
        )

        let waiterID = UUID()
        let frame: RawFrame
        do {
            frame = try await withCheckedThrowingContinuation { continuation in
                let nowNs = MonotonicClock.uptimeNanoseconds()
                lock.withLock {
                    let skipUntil: Int
                    let settleDeadlineNs: UInt64
                    if alreadyRunning && (subscribers.count > 0 || framesReceivedOnSession >= 4) {
                        skipUntil = 0
                        settleDeadlineNs = 0
                    } else {
                        skipUntil = 4
                        settleDeadlineNs = nowNs &+ 300_000_000 // ~300 ms exposure settle
                    }
                    let waiter = SnapshotWaiter(
                        id: waiterID,
                        skipUntilFrame: skipUntil,
                        settleDeadlineNs: settleDeadlineNs,
                        continuation: continuation
                    )
                    snapshotWaiters.append(waiter)
                    pendingOperations -= 1
                    releasedPending = true
                }

                sessionQueue.asyncAfter(deadline: .now() + 5.0) { [weak self] in
                    self?.timeoutSnapshotWaiter(id: waiterID)
                }
            }
        } catch {
            scheduleStopIfIdle()
            throw error
        }

        scheduleStopIfIdle()

        let jpeg = try encodeJPEG(frame: frame, quality: clampedQuality)
        let captureMs = Double(MonotonicClock.uptimeNanoseconds() - startNs) / 1_000_000.0
        return (
            jpeg: jpeg,
            width: frame.width,
            height: frame.height,
            deviceName: deviceName,
            captureMs: captureMs
        )
    }

    public func startStream(
        deviceID: String?,
        width: Int?,
        height: Int?,
        fps: Int?,
        writer: StreamEventWriter
    ) async throws -> (ring: ShmRingBuffer, metadata: JSONValue, stream: StreamAttachment) {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Camera permission is not granted")
        }

        lock.withLock { pendingOperations += 1 }
        defer {
            lock.withLock { pendingOperations -= 1 }
            scheduleStopIfIdle()
        }

        _ = try await ensureSessionRunning(
            requestedDeviceID: deviceID,
            preferredWidth: width,
            preferredFPS: fps
        )

        let firstFrame = try await waitForFirstFrame(timeoutSeconds: 5.0)

        let minSlotBytes = max(16 * 1024 * 1024, firstFrame.bytesPerRow * firstFrame.height + 65536)
        let ring: ShmRingBuffer
        do {
            ring = try ShmRingBuffer(slots: 4, slotBytes: minSlotBytes)
        } catch {
            throw GateError(code: "internal_error", message: "Failed to allocate shared memory ring: \(error.localizedDescription)")
        }

        let streamID = UUID().uuidString.lowercased()
        let minIntervalNs: UInt64
        if let fps, fps > 0 {
            let clampedFPS = min(max(fps, 1), 120)
            minIntervalNs = UInt64(1_000_000_000 / clampedFPS)
        } else {
            minIntervalNs = 0
        }

        let subscriber = CameraSubscriber(
            id: streamID,
            ring: ring,
            writer: writer,
            minFrameIntervalNs: minIntervalNs
        )

        lock.withLock {
            subscribers[streamID] = subscriber
        }

        let metadata = JSONValue.object(
            ring.metadataJSON(
                streamID: streamID,
                width: firstFrame.width,
                height: firstFrame.height,
                bytesPerRow: firstFrame.bytesPerRow
            )
        )

        let attachment = StreamAttachment(streamID: streamID) { [weak self] in
            self?.removeSubscriber(id: streamID)
        }

        return (ring: ring, metadata: metadata, stream: attachment)
    }

    public func stopAllStreams() {
        lock.lock()
        for (_, sub) in subscribers {
            sub.stopped = true
            sub.ring.seal()
        }
        subscribers.removeAll()

        let cancelledSnapshots = snapshotWaiters
        snapshotWaiters.removeAll()
        let cancelledFirstFrames = firstFrameWaiters
        firstFrameWaiters.removeAll()
        lock.unlock()

        let cancelError = GateError(code: "cancelled", message: "Camera session stopped")
        for waiter in cancelledSnapshots {
            waiter.continuation?.resume(throwing: cancelError)
            waiter.continuation = nil
        }
        for waiter in cancelledFirstFrames {
            waiter.continuation?.resume(throwing: cancelError)
            waiter.continuation = nil
        }

        scheduleStopIfIdle()
    }

    // MARK: - AVCaptureVideoDataOutputSampleBufferDelegate

    public func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        let captureStartNs = MonotonicClock.uptimeNanoseconds()
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else {
            return
        }

        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        guard let baseAddress = CVPixelBufferGetBaseAddress(pixelBuffer) else {
            return
        }

        let width = CVPixelBufferGetWidth(pixelBuffer)
        let height = CVPixelBufferGetHeight(pixelBuffer)
        let bytesPerRow = CVPixelBufferGetBytesPerRow(pixelBuffer)
        guard width > 0, height > 0, bytesPerRow >= width * 4 else {
            return
        }

        lock.lock()
        framesReceivedOnSession += 1
        let frameIndex = framesReceivedOnSession
        let currentSubscribers = Array(subscribers.values)

        var readySnapshotWaiters: [SnapshotWaiter] = []
        if !snapshotWaiters.isEmpty {
            var remaining: [SnapshotWaiter] = []
            remaining.reserveCapacity(snapshotWaiters.count)
            for waiter in snapshotWaiters {
                if waiter.skipUntilFrame == 0
                    || frameIndex >= waiter.skipUntilFrame
                    || captureStartNs >= waiter.settleDeadlineNs {
                    readySnapshotWaiters.append(waiter)
                } else {
                    remaining.append(waiter)
                }
            }
            snapshotWaiters = remaining
        }

        let readyFirstFrameWaiters = firstFrameWaiters
        firstFrameWaiters.removeAll()
        lock.unlock()

        // Copy frame once only if any one-shot waiter needs it.
        if !readySnapshotWaiters.isEmpty || !readyFirstFrameWaiters.isEmpty {
            let totalBytes = bytesPerRow * height
            let rawData = Data(bytes: baseAddress, count: totalBytes)
            let frame = RawFrame(
                data: rawData,
                width: width,
                height: height,
                bytesPerRow: bytesPerRow,
                captureStartNs: captureStartNs
            )
            for waiter in readyFirstFrameWaiters {
                waiter.continuation?.resume(returning: frame)
                waiter.continuation = nil
            }
            for waiter in readySnapshotWaiters {
                waiter.continuation?.resume(returning: frame)
                waiter.continuation = nil
            }
        }

        // Fan out to active shared-memory stream subscribers.
        var deadSubscriberIDs: [String] = []
        for sub in currentSubscribers {
            if sub.stopped {
                continue
            }
            if sub.minFrameIntervalNs > 0, sub.lastEmitNs > 0 {
                if captureStartNs < sub.lastEmitNs &+ sub.minFrameIntervalNs {
                    continue
                }
            }
            guard let tick = sub.ring.writeFrame(
                width: width,
                height: height,
                bytesPerRow: bytesPerRow,
                sourceBase: baseAddress,
                sourceBytesPerRow: bytesPerRow,
                captureStartNs: captureStartNs
            ) else {
                continue
            }

            sub.lastEmitNs = captureStartNs

            let event: [String: JSONValue] = [
                "event": .string("frame"),
                "stream_id": .string(sub.id),
                "seq": .int(Int64(clamping: tick.seq)),
                "slot": .int(Int64(tick.slot)),
                "width": .int(Int64(tick.width)),
                "height": .int(Int64(tick.height)),
                "bytes_per_row": .int(Int64(tick.bytesPerRow)),
                "byte_len": .int(Int64(tick.byteLen)),
                "ts_ns": .int(Int64(clamping: tick.tsNs)),
                "capture_to_ready_us": .int(Int64(tick.captureToReadyUs))
            ]

            if !sub.writer.sendJSONEvent(event) {
                deadSubscriberIDs.append(sub.id)
            }
        }

        if !deadSubscriberIDs.isEmpty {
            for id in deadSubscriberIDs {
                removeSubscriber(id: id)
            }
        }
    }

    // MARK: - Private helpers

    private func discoverVideoDevices() -> [AVCaptureDevice] {
        let discovery = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .external],
            mediaType: .video,
            position: .unspecified
        )
        return discovery.devices
    }

    private func positionString(_ position: AVCaptureDevice.Position) -> String {
        switch position {
        case .front:
            return "front"
        case .back:
            return "back"
        case .unspecified:
            return "unspecified"
        @unknown default:
            return "unspecified"
        }
    }

    private func ensureSessionRunning(
        requestedDeviceID: String?,
        preferredWidth: Int?,
        preferredFPS: Int?
    ) async throws -> (alreadyRunning: Bool, deviceName: String) {
        try await withCheckedThrowingContinuation { continuation in
            sessionQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: GateError(code: "internal_error", message: "Camera provider released"))
                    return
                }

                self.lock.lock()
                if let existingSession = self.session, existingSession.isRunning {
                    let currentID = self.activeDeviceID
                    let currentName = self.activeDeviceName
                    self.lock.unlock()

                    if let requestedDeviceID, !requestedDeviceID.isEmpty, requestedDeviceID != currentID {
                        continuation.resume(
                            throwing: GateError(
                                code: "device_busy",
                                message: "Camera session is already active on another device"
                            )
                        )
                        return
                    }
                    continuation.resume(returning: (alreadyRunning: true, deviceName: currentName))
                    return
                }
                self.lock.unlock()

                let devices = self.discoverVideoDevices()
                let selectedDevice: AVCaptureDevice?
                if let requestedDeviceID, !requestedDeviceID.isEmpty {
                    selectedDevice = devices.first(where: { $0.uniqueID == requestedDeviceID })
                    if selectedDevice == nil {
                        continuation.resume(
                            throwing: GateError(
                                code: "not_found",
                                message: "Camera device '\(requestedDeviceID)' not found"
                            )
                        )
                        return
                    }
                } else {
                    selectedDevice = AVCaptureDevice.default(for: .video) ?? devices.first
                }

                guard let device = selectedDevice else {
                    continuation.resume(
                        throwing: GateError(code: "not_found", message: "No camera device available")
                    )
                    return
                }

                let newSession = AVCaptureSession()
                newSession.beginConfiguration()

                let targetWidth = preferredWidth ?? 1280
                if targetWidth <= 1280, newSession.canSetSessionPreset(.hd1280x720) {
                    newSession.sessionPreset = .hd1280x720
                } else if targetWidth <= 1920, newSession.canSetSessionPreset(.hd1920x1080) {
                    newSession.sessionPreset = .hd1920x1080
                } else if newSession.canSetSessionPreset(.high) {
                    newSession.sessionPreset = .high
                }

                let input: AVCaptureDeviceInput
                do {
                    input = try AVCaptureDeviceInput(device: device)
                } catch {
                    newSession.commitConfiguration()
                    continuation.resume(
                        throwing: GateError(
                            code: "capture_failed",
                            message: "Failed to open camera input: \(error.localizedDescription)"
                        )
                    )
                    return
                }

                guard newSession.canAddInput(input) else {
                    newSession.commitConfiguration()
                    continuation.resume(
                        throwing: GateError(code: "capture_failed", message: "Cannot add camera input to session")
                    )
                    return
                }
                newSession.addInput(input)

                let videoOutput = AVCaptureVideoDataOutput()
                videoOutput.alwaysDiscardsLateVideoFrames = true
                videoOutput.videoSettings = [
                    kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA
                ]
                videoOutput.setSampleBufferDelegate(self, queue: self.outputQueue)

                guard newSession.canAddOutput(videoOutput) else {
                    newSession.commitConfiguration()
                    continuation.resume(
                        throwing: GateError(code: "capture_failed", message: "Cannot add video output to session")
                    )
                    return
                }
                newSession.addOutput(videoOutput)
                newSession.commitConfiguration()

                if let preferredFPS, preferredFPS > 0 {
                    self.configureFrameRate(device: device, fps: preferredFPS)
                }

                self.lock.lock()
                self.session = newSession
                self.activeDeviceID = device.uniqueID
                self.activeDeviceName = device.localizedName
                self.framesReceivedOnSession = 0
                self.lock.unlock()

                newSession.startRunning()

                continuation.resume(returning: (alreadyRunning: false, deviceName: device.localizedName))
            }
        }
    }

    private func configureFrameRate(device: AVCaptureDevice, fps: Int) {
        let targetRate = Double(min(max(fps, 1), 120))
        let ranges = device.activeFormat.videoSupportedFrameRateRanges
        guard let match = ranges.first(where: { targetRate >= $0.minFrameRate && targetRate <= $0.maxFrameRate }) else {
            return
        }
        let clampedRate = min(max(targetRate, match.minFrameRate), match.maxFrameRate)
        let duration = CMTime(value: 1, timescale: CMTimeScale(max(1, Int(clampedRate.rounded()))))
        do {
            try device.lockForConfiguration()
            defer { device.unlockForConfiguration() }
            device.activeVideoMinFrameDuration = duration
            device.activeVideoMaxFrameDuration = duration
        } catch {
            // Keep default frame rate if device rejects manual frame duration.
        }
    }

    private func waitForFirstFrame(timeoutSeconds: Double) async throws -> RawFrame {
        let waiterID = UUID()
        return try await withCheckedThrowingContinuation { continuation in
            let waiter = FirstFrameWaiter(id: waiterID, continuation: continuation)
            lock.lock()
            firstFrameWaiters.append(waiter)
            lock.unlock()

            sessionQueue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                self?.timeoutFirstFrameWaiter(id: waiterID)
            }
        }
    }

    private func timeoutSnapshotWaiter(id: UUID) {
        lock.lock()
        guard let index = snapshotWaiters.firstIndex(where: { $0.id == id }) else {
            lock.unlock()
            return
        }
        let waiter = snapshotWaiters.remove(at: index)
        lock.unlock()

        waiter.continuation?.resume(
            throwing: GateError(code: "timeout", message: "Timed out waiting for camera frame")
        )
        waiter.continuation = nil
    }

    private func timeoutFirstFrameWaiter(id: UUID) {
        lock.lock()
        guard let index = firstFrameWaiters.firstIndex(where: { $0.id == id }) else {
            lock.unlock()
            return
        }
        let waiter = firstFrameWaiters.remove(at: index)
        lock.unlock()

        waiter.continuation?.resume(
            throwing: GateError(code: "timeout", message: "Timed out waiting for initial camera frame")
        )
        waiter.continuation = nil
    }

    private func removeSubscriber(id: String) {
        let shouldStop = lock.withLock { () -> Bool in
            guard let removed = subscribers.removeValue(forKey: id) else {
                return false
            }
            removed.stopped = true
            removed.ring.seal()
            return subscribers.isEmpty
                && snapshotWaiters.isEmpty
                && firstFrameWaiters.isEmpty
                && pendingOperations == 0
        }

        if shouldStop {
            scheduleStopIfIdle()
        }
    }

    private func scheduleStopIfIdle() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            let sessionToStop = self.lock.withLock { () -> AVCaptureSession? in
                let idle = self.subscribers.isEmpty
                    && self.snapshotWaiters.isEmpty
                    && self.firstFrameWaiters.isEmpty
                    && self.pendingOperations == 0
                guard idle, let activeSession = self.session else {
                    return nil
                }
                self.session = nil
                self.activeDeviceID = nil
                self.activeDeviceName = ""
                self.framesReceivedOnSession = 0
                return activeSession
            }

            sessionToStop?.stopRunning()
        }
    }

    private func encodeJPEG(frame: RawFrame, quality: Double) throws -> Data {
        let colorSpace = CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGBitmapInfo(
            rawValue: CGImageAlphaInfo.noneSkipFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue
        )
        guard let provider = CGDataProvider(data: frame.data as CFData),
              let cgImage = CGImage(
                  width: frame.width,
                  height: frame.height,
                  bitsPerComponent: 8,
                  bitsPerPixel: 32,
                  bytesPerRow: frame.bytesPerRow,
                  space: colorSpace,
                  bitmapInfo: bitmapInfo,
                  provider: provider,
                  decode: nil,
                  shouldInterpolate: false,
                  intent: .defaultIntent
              ) else {
            throw GateError(code: "encode_failed", message: "Failed to construct image from camera frame")
        }

        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            output,
            UTType.jpeg.identifier as CFString,
            1,
            nil
        ) else {
            throw GateError(code: "encode_failed", message: "Failed to create JPEG encoder destination")
        }

        let options = [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary
        CGImageDestinationAddImage(destination, cgImage, options)

        guard CGImageDestinationFinalize(destination) else {
            throw GateError(code: "encode_failed", message: "Failed to finalize JPEG image")
        }

        return output as Data
    }
}
