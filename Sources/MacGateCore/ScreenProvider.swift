import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import ImageIO
import ScreenCaptureKit
import UniformTypeIdentifiers

public struct WindowOwnerInfo: Sendable {
    public let windowID: UInt32
    public let appName: String?
    public let bundleID: String?
    public let pid: Int32
    public let title: String?

    public init(
        windowID: UInt32,
        appName: String?,
        bundleID: String?,
        pid: Int32,
        title: String?
    ) {
        self.windowID = windowID
        self.appName = appName
        self.bundleID = bundleID
        self.pid = pid
        self.title = title
    }
}

public final class ScreenProvider: NSObject, @unchecked Sendable {
    private final class ScreenStreamOutput: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
        let streamID: String
        let ring: ShmRingBuffer
        let writer: StreamEventWriter
        private let onStop: @Sendable () -> Void
        private let stateLock = NSLock()
        private var stopped: Bool = false

        init(
            streamID: String,
            ring: ShmRingBuffer,
            writer: StreamEventWriter,
            onStop: @escaping @Sendable () -> Void
        ) {
            self.streamID = streamID
            self.ring = ring
            self.writer = writer
            self.onStop = onStop
            super.init()
        }

        func markStopped() {
            stateLock.withLock { stopped = true }
        }

        private func isStopped() -> Bool {
            stateLock.withLock { stopped }
        }

        func stream(
            _ stream: SCStream,
            didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
            of type: SCStreamOutputType
        ) {
            guard type == .screen, !isStopped(), CMSampleBufferIsValid(sampleBuffer) else {
                return
            }

            guard let attachmentsArray = CMSampleBufferGetSampleAttachmentsArray(
                      sampleBuffer,
                      createIfNecessary: false
                  ) as? [[SCStreamFrameInfo: Any]],
                  let attachments = attachmentsArray.first,
                  let statusRawValue = attachments[.status] as? Int,
                  let status = SCFrameStatus(rawValue: statusRawValue),
                  status == .complete else {
                return
            }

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
            let sourceBytesPerRow = CVPixelBufferGetBytesPerRow(pixelBuffer)
            guard width > 0, height > 0, sourceBytesPerRow >= width * 4 else {
                return
            }

            let packedBytesPerRow = width * 4
            let destBytesPerRow = (height * sourceBytesPerRow <= ring.slotBytes)
                ? sourceBytesPerRow
                : packedBytesPerRow

            guard let tick = ring.writeFrame(
                width: width,
                height: height,
                bytesPerRow: destBytesPerRow,
                sourceBase: baseAddress,
                sourceBytesPerRow: sourceBytesPerRow,
                captureStartNs: captureStartNs
            ) else {
                return
            }

            let event: [String: JSONValue] = [
                "event": .string("frame"),
                "stream_id": .string(streamID),
                "seq": .int(Int64(clamping: tick.seq)),
                "slot": .int(Int64(tick.slot)),
                "width": .int(Int64(tick.width)),
                "height": .int(Int64(tick.height)),
                "bytes_per_row": .int(Int64(tick.bytesPerRow)),
                "byte_len": .int(Int64(tick.byteLen)),
                "ts_ns": .int(Int64(clamping: tick.tsNs)),
                "capture_to_ready_us": .int(Int64(tick.captureToReadyUs))
            ]

            if !writer.sendJSONEvent(event) {
                markStopped()
                onStop()
            }
        }

        func stream(_ stream: SCStream, didStopWithError error: any Error) {
            markStopped()
            onStop()
        }
    }

    private final class ActiveStreamEntry: @unchecked Sendable {
        let stream: SCStream
        let output: ScreenStreamOutput
        let ring: ShmRingBuffer

        init(stream: SCStream, output: ScreenStreamOutput, ring: ShmRingBuffer) {
            self.stream = stream
            self.output = output
            self.ring = ring
        }
    }

    private let lock = NSLock()
    private let sampleQueue = DispatchQueue(label: "com.macgate.screen.output", qos: .userInteractive)
    private var activeStreams: [String: ActiveStreamEntry] = [:]

    public override init() {
        super.init()
    }

    public var activeStreamCount: Int {
        lock.withLock { activeStreams.count }
    }

    public func permissionStatus() -> PermissionStatus {
        CGPreflightScreenCaptureAccess() ? .granted : .denied
    }

    public func requestPermission() -> Bool {
        CGRequestScreenCaptureAccess()
    }

    public func listDisplays() async throws -> JSONValue {
        try await listDisplays(allowedApps: nil)
    }

    public func listDisplays(allowedApps: [String]?) async throws -> JSONValue {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Screen Recording permission is not granted")
        }

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            throw GateError(code: "capture_failed", message: "Failed to enumerate displays and windows: \(error.localizedDescription)")
        }

        let displays: [JSONValue] = content.displays.map { display in
            .object([
                "display_id": .int(Int64(display.displayID)),
                "width": .int(Int64(display.width)),
                "height": .int(Int64(display.height))
            ])
        }

        let allowedSet: Set<String>? = allowedApps.map { apps in
            Set(apps.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
        }

        let filteredWindows = content.windows.filter { window in
            guard let allowedSet else { return true }
            guard !allowedSet.isEmpty else { return false }
            let appName = window.owningApplication?.applicationName
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let bundleID = window.owningApplication?.bundleIdentifier
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let nameMatch = appName.map { allowedSet.contains($0) } ?? false
            let bundleMatch = bundleID.map { allowedSet.contains($0) } ?? false
            return nameMatch || bundleMatch
        }

        let windows: [JSONValue] = filteredWindows.map { window in
            .object([
                "window_id": .int(Int64(window.windowID)),
                "title": .string(window.title ?? ""),
                "app_name": .string(window.owningApplication?.applicationName ?? ""),
                "bundle_id": .string(window.owningApplication?.bundleIdentifier ?? ""),
                "pid": .int(Int64(window.owningApplication?.processID ?? 0)),
                "frame": .object([
                    "x": .double(Double(window.frame.origin.x)),
                    "y": .double(Double(window.frame.origin.y)),
                    "width": .double(Double(window.frame.size.width)),
                    "height": .double(Double(window.frame.size.height))
                ])
            ])
        }

        return .object([
            "displays": .array(displays),
            "windows": .array(windows)
        ])
    }

    public func windowOwner(windowID: UInt32) async throws -> WindowOwnerInfo? {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Screen Recording permission is not granted")
        }

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            throw GateError(code: "capture_failed", message: "Failed to query shareable content: \(error.localizedDescription)")
        }

        guard let window = content.windows.first(where: { $0.windowID == windowID }) else {
            return nil
        }

        return WindowOwnerInfo(
            windowID: window.windowID,
            appName: window.owningApplication?.applicationName,
            bundleID: window.owningApplication?.bundleIdentifier,
            pid: window.owningApplication?.processID ?? 0,
            title: window.title
        )
    }

    public func displayExists(displayID: UInt32) async throws -> Bool {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Screen Recording permission is not granted")
        }

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            throw GateError(code: "capture_failed", message: "Failed to query shareable content: \(error.localizedDescription)")
        }

        return content.displays.contains(where: { $0.displayID == displayID })
    }

    public func captureSnapshot(
        displayID: UInt32?,
        windowID: UInt32?,
        format: String,
        quality: Double
    ) async throws -> (data: Data, width: Int, height: Int, format: String, captureMs: Double) {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Screen Recording permission is not granted")
        }

        let normalizedFormat: String
        switch format.lowercased() {
        case "png":
            normalizedFormat = "png"
        case "jpeg", "jpg":
            normalizedFormat = "jpeg"
        default:
            throw GateError(code: "invalid_params", message: "Unsupported image format '\(format)'; expected 'png' or 'jpeg'")
        }

        let clampedQuality = min(max(quality, 0.1), 1.0)
        let startNs = MonotonicClock.uptimeNanoseconds()

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            throw GateError(code: "capture_failed", message: "Failed to query shareable content: \(error.localizedDescription)")
        }

        let filter: SCContentFilter
        let fallbackWidth: Int
        let fallbackHeight: Int

        if let windowID {
            guard let window = content.windows.first(where: { $0.windowID == windowID }) else {
                throw GateError(code: "not_found", message: "Window \(windowID) not found")
            }
            filter = SCContentFilter(desktopIndependentWindow: window)
            fallbackWidth = max(1, Int(window.frame.size.width.rounded()))
            fallbackHeight = max(1, Int(window.frame.size.height.rounded()))
        } else {
            let display: SCDisplay?
            if let displayID {
                display = content.displays.first(where: { $0.displayID == displayID })
                if display == nil {
                    throw GateError(code: "not_found", message: "Display \(displayID) not found")
                }
            } else {
                let mainID = CGMainDisplayID()
                display = content.displays.first(where: { $0.displayID == mainID }) ?? content.displays.first
            }

            guard let targetDisplay = display else {
                throw GateError(code: "not_found", message: "No display available for capture")
            }
            filter = SCContentFilter(display: targetDisplay, excludingWindows: [])
            fallbackWidth = max(1, targetDisplay.width)
            fallbackHeight = max(1, targetDisplay.height)
        }

        let config = SCStreamConfiguration()
        let pixelScale = CGFloat(max(filter.pointPixelScale, 1.0))
        let contentWidth = Int((filter.contentRect.width * pixelScale).rounded())
        let contentHeight = Int((filter.contentRect.height * pixelScale).rounded())
        config.width = contentWidth > 0 ? contentWidth : fallbackWidth
        config.height = contentHeight > 0 ? contentHeight : fallbackHeight
        config.scalesToFit = false
        config.showsCursor = true

        let cgImage: CGImage
        do {
            cgImage = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
        } catch {
            throw GateError(code: "capture_failed", message: "Screen capture failed: \(error.localizedDescription)")
        }

        let encoded = try encodeImage(cgImage, format: normalizedFormat, quality: clampedQuality)
        let captureMs = Double(MonotonicClock.uptimeNanoseconds() - startNs) / 1_000_000.0
        return (
            data: encoded,
            width: cgImage.width,
            height: cgImage.height,
            format: normalizedFormat,
            captureMs: captureMs
        )
    }

    public func startStream(
        displayID: UInt32?,
        width: Int?,
        height: Int?,
        fps: Int?,
        writer: StreamEventWriter
    ) async throws -> (ring: ShmRingBuffer, metadata: JSONValue, stream: StreamAttachment) {
        guard permissionStatus() == .granted else {
            throw GateError(code: "permission_denied", message: "Screen Recording permission is not granted")
        }

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            throw GateError(code: "capture_failed", message: "Failed to query shareable content: \(error.localizedDescription)")
        }

        let display: SCDisplay?
        if let displayID {
            display = content.displays.first(where: { $0.displayID == displayID })
            if display == nil {
                throw GateError(code: "not_found", message: "Display \(displayID) not found")
            }
        } else {
            let mainID = CGMainDisplayID()
            display = content.displays.first(where: { $0.displayID == mainID }) ?? content.displays.first
        }

        guard let targetDisplay = display else {
            throw GateError(code: "not_found", message: "No display available for streaming")
        }

        let targetWidth = max(2, width ?? targetDisplay.width)
        let targetHeight = max(2, height ?? targetDisplay.height)
        let clampedFPS = min(max(fps ?? 30, 1), 120)

        let estimatedBytesPerRow = ((targetWidth * 4 + 4095) / 4096) * 4096
        let slotBytes = max(
            estimatedBytesPerRow * targetHeight + 65536,
            16 * 1024 * 1024
        )

        let ring: ShmRingBuffer
        do {
            ring = try ShmRingBuffer(slots: 4, slotBytes: slotBytes)
        } catch {
            throw GateError(code: "internal_error", message: "Failed to allocate shared memory ring: \(error.localizedDescription)")
        }

        let streamID = UUID().uuidString.lowercased()
        let filter = SCContentFilter(display: targetDisplay, excludingWindows: [])
        let config = SCStreamConfiguration()
        config.pixelFormat = kCVPixelFormatType_32BGRA
        config.width = targetWidth
        config.height = targetHeight
        config.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(clampedFPS))
        config.queueDepth = 4
        config.showsCursor = true
        config.scalesToFit = true

        let output = ScreenStreamOutput(
            streamID: streamID,
            ring: ring,
            writer: writer
        ) { [weak self] in
            self?.stopStream(id: streamID)
        }

        let scStream = SCStream(filter: filter, configuration: config, delegate: output)
        do {
            try scStream.addStreamOutput(output, type: .screen, sampleHandlerQueue: sampleQueue)
            try await scStream.startCapture()
        } catch {
            output.markStopped()
            throw GateError(code: "capture_failed", message: "Failed to start screen stream: \(error.localizedDescription)")
        }

        let entry = ActiveStreamEntry(stream: scStream, output: output, ring: ring)
        lock.withLock {
            activeStreams[streamID] = entry
        }

        let metadata = JSONValue.object(
            ring.metadataJSON(
                streamID: streamID,
                width: targetWidth,
                height: targetHeight,
                bytesPerRow: targetWidth * 4
            )
        )

        let attachment = StreamAttachment(streamID: streamID) { [weak self] in
            self?.stopStream(id: streamID)
        }

        return (ring: ring, metadata: metadata, stream: attachment)
    }

    public func stopAllStreams() {
        let entries = lock.withLock { () -> [ActiveStreamEntry] in
            let all = Array(activeStreams.values)
            activeStreams.removeAll()
            return all
        }

        for entry in entries {
            entry.output.markStopped()
            entry.ring.seal()
            Task {
                let keptRing = entry.ring
                try? await entry.stream.stopCapture()
                _ = keptRing
            }
        }
    }

    // MARK: - Private helpers

    private func stopStream(id: String) {
        guard let entry = lock.withLock({ activeStreams.removeValue(forKey: id) }) else {
            return
        }

        entry.output.markStopped()
        entry.ring.seal()
        Task {
            let keptRing = entry.ring
            try? await entry.stream.stopCapture()
            _ = keptRing
        }
    }

    private func encodeImage(_ image: CGImage, format: String, quality: Double) throws -> Data {
        let output = NSMutableData()
        let utType: UTType = (format == "jpeg") ? .jpeg : .png

        guard let destination = CGImageDestinationCreateWithData(
            output,
            utType.identifier as CFString,
            1,
            nil
        ) else {
            throw GateError(code: "encode_failed", message: "Failed to create \(format.uppercased()) encoder destination")
        }

        let options: CFDictionary?
        if format == "jpeg" {
            options = [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary
        } else {
            options = nil
        }

        CGImageDestinationAddImage(destination, image, options)
        guard CGImageDestinationFinalize(destination) else {
            throw GateError(code: "encode_failed", message: "Failed to finalize \(format.uppercased()) image")
        }

        return output as Data
    }
}
