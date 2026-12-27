import AVFoundation
import CoreGraphics
import CoreMedia
import Foundation
import ScreenCaptureKit

public final class AudioProvider: NSObject, @unchecked Sendable {
    private static let minSeconds = 0.2
    private static let maxSeconds = 60.0
    private static let minSampleRate = 8_000
    private static let maxSampleRate = 48_000
    private static let defaultMicSampleRate = 16_000
    private static let defaultSystemSampleRate = 48_000
    private static let floorDecibels = -120.0

    /// Coordinates cancellation and serialised, at-most-once teardown for a single recording.
    final class RecordingHandle: @unchecked Sendable {
        private let lock = NSLock()
        private var aborted = false
        private var abortReason: String?
        private var didTeardown = false
        private var teardown: (@Sendable () -> Void)?

        var isAborted: Bool {
            lock.withLock { aborted }
        }

        var reason: String? {
            lock.withLock { abortReason }
        }

        /// Installs the teardown closure. If cancellation already happened, runs it immediately once.
        func setTeardown(_ closure: @escaping @Sendable () -> Void) {
            let runNow: (@Sendable () -> Void)? = lock.withLock {
                if didTeardown {
                    return nil
                }
                if aborted {
                    didTeardown = true
                    return closure
                }
                teardown = closure
                return nil
            }
            runNow?()
        }

        /// Marks the recording aborted (preserving the first reason) and executes teardown at most once.
        func cancel(reason: String) {
            let work: (@Sendable () -> Void)? = lock.withLock {
                if !aborted {
                    aborted = true
                    abortReason = reason
                }
                guard !didTeardown, let closure = teardown else {
                    return nil
                }
                didTeardown = true
                teardown = nil
                return closure
            }
            work?()
        }

        /// Executes teardown at most once without flipping `aborted` (used by normal completion `defer`).
        func finish() {
            let work: (@Sendable () -> Void)? = lock.withLock {
                guard !didTeardown, let closure = teardown else {
                    return nil
                }
                didTeardown = true
                teardown = nil
                return closure
            }
            work?()
        }
    }

    private final class EngineHolder: @unchecked Sendable {
        let engine: AVAudioEngine
        let inputNode: AVAudioInputNode
        init(engine: AVAudioEngine, inputNode: AVAudioInputNode) {
            self.engine = engine
            self.inputNode = inputNode
        }
    }

    private final class SCStreamHolder: @unchecked Sendable {
        let stream: SCStream
        init(stream: SCStream) {
            self.stream = stream
        }
    }

    private let recordingsLock = NSLock()
    private var activeRecordings: [String: RecordingHandle] = [:]

    public override init() {
        super.init()
    }

    func registerRecordingHandle(id: String, handle: RecordingHandle) {
        recordingsLock.withLock {
            activeRecordings[id] = handle
        }
    }

    func unregisterRecordingHandle(id: String) {
        recordingsLock.withLock {
            _ = activeRecordings.removeValue(forKey: id)
        }
    }

    public func stopAllRecordings(reason: String = "paused") {
        let handles = recordingsLock.withLock { () -> [RecordingHandle] in
            let current = Array(activeRecordings.values)
            activeRecordings.removeAll()
            return current
        }
        for handle in handles {
            handle.cancel(reason: reason)
        }
    }

    public func micPermissionStatus() -> PermissionStatus {
        switch AVCaptureDevice.authorizationStatus(for: .audio) {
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

    public func requestMicPermission() async -> Bool {
        await AVCaptureDevice.requestAccess(for: .audio)
    }

    public func listDevices() -> JSONValue {
        let session = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.microphone, .external],
            mediaType: .audio,
            position: .unspecified
        )
        let devices = session.devices.map { device -> JSONValue in
            .object([
                "id": .string(device.uniqueID),
                "name": .string(device.localizedName),
                "model_id": .string(device.modelID),
                "manufacturer": .string(device.manufacturer)
            ])
        }
        return .array(devices)
    }

    public func record(
        source: String,
        seconds: Double,
        sampleRate: Int?,
        onRegisterAbort: (@Sendable (@escaping @Sendable (String) -> Void) -> Void)? = nil
    ) async throws -> (wav: Data, metadata: JSONValue) {
        let normalizedSource = source.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard normalizedSource == "mic" || normalizedSource == "system" else {
            throw GateError(
                code: "invalid_params",
                message: "Unsupported audio source '\(source)'; expected 'mic' or 'system'"
            )
        }
        guard seconds.isFinite else {
            throw GateError(code: "invalid_params", message: "seconds must be a finite number")
        }

        let clampedSeconds = max(Self.minSeconds, min(Self.maxSeconds, seconds))
        let defaultRate = normalizedSource == "mic" ? Self.defaultMicSampleRate : Self.defaultSystemSampleRate
        let targetSampleRate = max(Self.minSampleRate, min(Self.maxSampleRate, sampleRate ?? defaultRate))

        let startNs = MonotonicClock.uptimeNanoseconds()
        let pcmSamples: [Int16]
        let channels: Int
        let framesCaptured: Int

        let recordingID = UUID().uuidString.lowercased()
        let handle = RecordingHandle()
        registerRecordingHandle(id: recordingID, handle: handle)
        defer {
            unregisterRecordingHandle(id: recordingID)
            handle.finish()
        }
        onRegisterAbort?({ [weak self] reason in
            self?.unregisterRecordingHandle(id: recordingID)
            handle.cancel(reason: reason)
        })

        if normalizedSource == "mic" {
            channels = 1
            let captured = try await recordMicrophone(
                handle: handle,
                seconds: clampedSeconds,
                sampleRate: targetSampleRate
            )
            pcmSamples = captured.samples
            framesCaptured = captured.framesCaptured
        } else {
            channels = 2
            let captured = try await recordSystemAudio(
                handle: handle,
                seconds: clampedSeconds,
                sampleRate: targetSampleRate
            )
            pcmSamples = captured.samples
            framesCaptured = captured.framesCaptured
        }

        let captureMs = Double(MonotonicClock.uptimeNanoseconds() - startNs) / 1_000_000.0
        let wav = Self.buildWAV(samples: pcmSamples, sampleRate: targetSampleRate, channels: channels)
        let (rmsDb, peakDb) = Self.computeLevels(samples: pcmSamples)
        let durationS = Double(pcmSamples.count / channels) / Double(targetSampleRate)

        let metadata: JSONValue = .object([
            "source": .string(normalizedSource),
            "duration_s": .double(durationS),
            "sample_rate": .int(Int64(targetSampleRate)),
            "channels": .int(Int64(channels)),
            "bits_per_sample": .int(16),
            "rms_db": .double(rmsDb),
            "peak_db": .double(peakDb),
            "capture_ms": .double(captureMs),
            "pcm_samples": .int(Int64(pcmSamples.count)),
            "frames_captured": .int(Int64(framesCaptured))
        ])

        return (wav: wav, metadata: metadata)
    }

    // MARK: - Microphone Capture

    private func recordMicrophone(
        handle: RecordingHandle,
        seconds: Double,
        sampleRate: Int
    ) async throws -> (samples: [Int16], framesCaptured: Int) {
        guard micPermissionStatus() == .granted else {
            throw GateError(
                code: "permission_denied",
                message: "Microphone permission is not granted"
            )
        }

        let targetFrameCount = max(1, Int((seconds * Double(sampleRate)).rounded()))
        let engine = AVAudioEngine()
        let inputNode = engine.inputNode
        let inputFormat = inputNode.outputFormat(forBus: 0)

        guard inputFormat.sampleRate > 0, inputFormat.channelCount > 0 else {
            throw GateError(
                code: "audio_error",
                message: "No active audio input format available"
            )
        }

        guard let outputFormat = AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(sampleRate),
            channels: 1,
            interleaved: true
        ) else {
            throw GateError(
                code: "audio_error",
                message: "Failed to construct target PCM format for \(sampleRate) Hz"
            )
        }

        guard let converter = AVAudioConverter(from: inputFormat, to: outputFormat) else {
            throw GateError(
                code: "audio_error",
                message: "Failed to create audio converter from \(inputFormat.sampleRate) Hz to \(sampleRate) Hz"
            )
        }

        let accumulator = PCMBufferAccumulator(maxSamples: targetFrameCount)
        let ratio = Double(sampleRate) / inputFormat.sampleRate

        inputNode.installTap(onBus: 0, bufferSize: 4096, format: inputFormat) { buffer, _ in
            guard buffer.frameLength > 0, !accumulator.isFull else { return }

            let estimatedOut = AVAudioFrameCount(max(1, Int(ceil(Double(buffer.frameLength) * ratio)) + 64))
            guard let outBuffer = AVAudioPCMBuffer(pcmFormat: outputFormat, frameCapacity: estimatedOut) else {
                return
            }

            var supplied = false
            var conversionError: NSError?
            let status = converter.convert(to: outBuffer, error: &conversionError) { _, outStatus in
                if supplied {
                    outStatus.pointee = .noDataNow
                    return nil
                }
                supplied = true
                outStatus.pointee = .haveData
                return buffer
            }

            guard conversionError == nil,
                  status == .haveData || status == .inputRanDry || status == .endOfStream,
                  outBuffer.frameLength > 0,
                  let channelData = outBuffer.int16ChannelData else {
                return
            }

            let count = Int(outBuffer.frameLength)
            let pointer = UnsafeBufferPointer(start: channelData[0], count: count)
            accumulator.append(pointer, frames: count)
        }

        let engineHolder = EngineHolder(engine: engine, inputNode: inputNode)
        handle.setTeardown {
            engineHolder.inputNode.removeTap(onBus: 0)
            engineHolder.engine.stop()
        }
        defer {
            handle.finish()
        }

        if handle.isAborted {
            throw GateError(code: "cancelled", message: "Audio recording aborted (\(handle.reason ?? "cancelled"))")
        }

        engine.prepare()
        do {
            try engine.start()
        } catch {
            throw GateError(
                code: "audio_error",
                message: "Failed to start audio engine: \(error.localizedDescription)"
            )
        }

        let deadlineNs = MonotonicClock.uptimeNanoseconds() + UInt64((seconds + 0.15) * 1_000_000_000.0)
        while !accumulator.isFull && MonotonicClock.uptimeNanoseconds() < deadlineNs {
            if Task.isCancelled || handle.isAborted { break }
            try? await Task.sleep(for: .milliseconds(20))
        }

        if handle.isAborted {
            throw GateError(code: "cancelled", message: "Audio recording aborted (\(handle.reason ?? "cancelled"))")
        }

        return accumulator.snapshot()
    }

    // MARK: - System Audio Capture (ScreenCaptureKit)

    private func recordSystemAudio(
        handle: RecordingHandle,
        seconds: Double,
        sampleRate: Int
    ) async throws -> (samples: [Int16], framesCaptured: Int) {
        guard CGPreflightScreenCaptureAccess() else {
            throw GateError(
                code: "permission_denied",
                message: "Screen & System Audio Recording permission is not granted"
            )
        }

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            throw GateError(
                code: "audio_error",
                message: "Failed to query shareable content: \(error.localizedDescription)"
            )
        }

        let mainDisplayID = CGMainDisplayID()
        guard let display = content.displays.first(where: { $0.displayID == mainDisplayID })
            ?? content.displays.first else {
            throw GateError(
                code: "not_found",
                message: "No display available for system audio capture"
            )
        }

        let filter = SCContentFilter(display: display, excludingWindows: [])
        let config = SCStreamConfiguration()
        config.capturesAudio = true
        config.excludesCurrentProcessAudio = true
        config.sampleRate = sampleRate
        config.channelCount = 2
        config.width = 2
        config.height = 2
        config.minimumFrameInterval = CMTime(value: 1, timescale: 1)

        let targetFrameCount = max(1, Int((seconds * Double(sampleRate)).rounded()))
        let targetSampleCount = targetFrameCount * 2
        let accumulator = PCMBufferAccumulator(maxSamples: targetSampleCount)
        let output = SystemAudioStreamOutput(accumulator: accumulator)
        let queue = DispatchQueue(label: "com.macgate.audio.system", qos: .userInteractive)
        let stream = SCStream(filter: filter, configuration: config, delegate: output)
        let streamHolder = SCStreamHolder(stream: stream)
        handle.setTeardown {
            Task {
                try? await streamHolder.stream.stopCapture()
                try? streamHolder.stream.removeStreamOutput(output, type: .audio)
            }
        }
        defer {
            handle.finish()
        }

        if handle.isAborted {
            throw GateError(code: "cancelled", message: "System audio recording aborted (\(handle.reason ?? "cancelled"))")
        }

        do {
            try stream.addStreamOutput(output, type: .audio, sampleHandlerQueue: queue)
            try await stream.startCapture()
        } catch {
            throw GateError(
                code: "audio_error",
                message: "Failed to start system audio capture: \(error.localizedDescription)"
            )
        }

        let waitMs = max(1, Int64((seconds * 1000.0).rounded()))
        let deadlineNs = MonotonicClock.uptimeNanoseconds() + UInt64(waitMs) * 1_000_000
        while MonotonicClock.uptimeNanoseconds() < deadlineNs {
            if Task.isCancelled || handle.isAborted || output.hasError { break }
            let remainingNs = deadlineNs - min(deadlineNs, MonotonicClock.uptimeNanoseconds())
            let sleepMs = min(Int64(50), max(Int64(1), Int64(remainingNs / 1_000_000)))
            try? await Task.sleep(for: .milliseconds(sleepMs))
        }

        handle.finish()

        if handle.isAborted {
            throw GateError(code: "cancelled", message: "System audio recording aborted (\(handle.reason ?? "cancelled"))")
        }

        let captured = accumulator.snapshot()
        if captured.framesCaptured == 0 {
            if let streamError = output.error {
                throw GateError(
                    code: "audio_error",
                    message: "System audio stream failed: \(streamError.localizedDescription)"
                )
            }
            return (
                samples: [Int16](repeating: 0, count: targetSampleCount),
                framesCaptured: 0
            )
        }
        return captured
    }

    // MARK: - WAV & Metrics

    private static func buildWAV(samples: [Int16], sampleRate: Int, channels: Int) -> Data {
        let bitsPerSample = 16
        let bytesPerSample = bitsPerSample / 8
        let byteRate = UInt32(sampleRate * channels * bytesPerSample)
        let blockAlign = UInt16(channels * bytesPerSample)
        let dataByteCount = samples.count * bytesPerSample
        let riffSize = UInt32(36 + dataByteCount)

        var data = Data(capacity: 44 + dataByteCount)
        data.append(contentsOf: "RIFF".utf8)
        appendLE(&data, riffSize)
        data.append(contentsOf: "WAVE".utf8)
        data.append(contentsOf: "fmt ".utf8)
        appendLE(&data, UInt32(16)) // PCM fmt chunk size
        appendLE(&data, UInt16(1))  // Audio format: PCM
        appendLE(&data, UInt16(channels))
        appendLE(&data, UInt32(sampleRate))
        appendLE(&data, byteRate)
        appendLE(&data, blockAlign)
        appendLE(&data, UInt16(bitsPerSample))
        data.append(contentsOf: "data".utf8)
        appendLE(&data, UInt32(dataByteCount))

        samples.withUnsafeBufferPointer { buffer in
            guard let base = buffer.baseAddress else { return }
            data.append(UnsafeBufferPointer(start: UnsafeRawPointer(base).assumingMemoryBound(to: UInt8.self), count: dataByteCount))
        }
        return data
    }

    private static func appendLE<T: FixedWidthInteger>(_ data: inout Data, _ value: T) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func computeLevels(samples: [Int16]) -> (rmsDb: Double, peakDb: Double) {
        guard !samples.isEmpty else {
            return (floorDecibels, floorDecibels)
        }

        var sumSquares = 0.0
        var peak = 0.0
        for sample in samples {
            let norm = Double(sample) / 32768.0
            sumSquares += norm * norm
            let mag = abs(norm)
            if mag > peak {
                peak = mag
            }
        }

        let rms = sqrt(sumSquares / Double(samples.count))
        let rmsDb = clampedDecibels(rms)
        let peakDb = clampedDecibels(peak)
        return (rmsDb, peakDb)
    }

    private static func clampedDecibels(_ linear: Double) -> Double {
        guard linear > 0 else { return floorDecibels }
        let db = 20.0 * log10(linear)
        guard db.isFinite else { return floorDecibels }
        return max(floorDecibels, db)
    }
}

// MARK: - Internal Audio Helpers

private final class PCMBufferAccumulator: @unchecked Sendable {
    private let lock = NSLock()
    private let maxSamples: Int
    private var samples: [Int16] = []
    private var framesCaptured: Int = 0

    init(maxSamples: Int) {
        self.maxSamples = maxSamples
        self.samples.reserveCapacity(min(maxSamples, 48_000 * 10))
    }

    var isFull: Bool {
        lock.lock()
        defer { lock.unlock() }
        return samples.count >= maxSamples
    }

    func append(_ buffer: UnsafeBufferPointer<Int16>, frames: Int) {
        lock.lock()
        defer { lock.unlock() }
        framesCaptured += frames
        let remaining = maxSamples - samples.count
        guard remaining > 0 else { return }
        let take = min(remaining, buffer.count)
        samples.append(contentsOf: buffer.prefix(take))
    }

    func appendStereo(_ interleaved: [Int16], frames: Int) {
        lock.lock()
        defer { lock.unlock() }
        framesCaptured += frames
        let remaining = maxSamples - samples.count
        guard remaining > 0 else { return }
        let take = min(remaining, interleaved.count)
        samples.append(contentsOf: interleaved.prefix(take))
    }

    func snapshot() -> (samples: [Int16], framesCaptured: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (samples, framesCaptured)
    }
}

private final class SystemAudioStreamOutput: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private let accumulator: PCMBufferAccumulator
    private let lock = NSLock()
    private var streamError: Error?

    init(accumulator: PCMBufferAccumulator) {
        self.accumulator = accumulator
        super.init()
    }

    var error: Error? {
        lock.lock()
        defer { lock.unlock() }
        return streamError
    }

    var hasError: Bool {
        error != nil
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        lock.lock()
        streamError = error
        lock.unlock()
    }

    func stream(
        _ stream: SCStream,
        didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
        of type: SCStreamOutputType
    ) {
        guard type == .audio,
              CMSampleBufferIsValid(sampleBuffer),
              CMSampleBufferDataIsReady(sampleBuffer),
              !accumulator.isFull else {
            return
        }

        guard let formatDesc = CMSampleBufferGetFormatDescription(sampleBuffer),
              let asbdPtr = CMAudioFormatDescriptionGetStreamBasicDescription(formatDesc) else {
            return
        }
        let asbd = asbdPtr.pointee
        guard asbd.mFormatID == kAudioFormatLinearPCM else { return }

        var requiredSize = 0
        let sizeStatus = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sampleBuffer,
            bufferListSizeNeededOut: &requiredSize,
            bufferListOut: nil,
            bufferListSize: 0,
            blockBufferAllocator: nil,
            blockBufferMemoryAllocator: nil,
            flags: kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment,
            blockBufferOut: nil
        )
        guard sizeStatus == noErr, requiredSize >= MemoryLayout<AudioBufferList>.size else {
            return
        }

        let rawBuffer = UnsafeMutableRawPointer.allocate(
            byteCount: requiredSize,
            alignment: MemoryLayout<AudioBufferList>.alignment
        )
        defer { rawBuffer.deallocate() }

        let ablPtr = rawBuffer.assumingMemoryBound(to: AudioBufferList.self)
        var blockBuffer: CMBlockBuffer?
        let fillStatus = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sampleBuffer,
            bufferListSizeNeededOut: nil,
            bufferListOut: ablPtr,
            bufferListSize: requiredSize,
            blockBufferAllocator: nil,
            blockBufferMemoryAllocator: nil,
            flags: kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment,
            blockBufferOut: &blockBuffer
        )
        guard fillStatus == noErr else { return }

        let buffers = UnsafeMutableAudioBufferListPointer(ablPtr)
        guard !buffers.isEmpty else { return }

        let isFloat = (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0
        let isSignedInt = (asbd.mFormatFlags & kAudioFormatFlagIsSignedInteger) != 0
        let isNonInterleaved = (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0
        let bitsPerChannel = Int(asbd.mBitsPerChannel)

        if isFloat && bitsPerChannel == 32 {
            appendFloat32(
                buffers: buffers,
                isNonInterleaved: isNonInterleaved,
                channelsPerFrame: max(1, Int(asbd.mChannelsPerFrame))
            )
        } else if isSignedInt && bitsPerChannel == 16 {
            appendInt16(
                buffers: buffers,
                isNonInterleaved: isNonInterleaved,
                channelsPerFrame: max(1, Int(asbd.mChannelsPerFrame))
            )
        }
    }

    private func appendFloat32(
        buffers: UnsafeMutableAudioBufferListPointer,
        isNonInterleaved: Bool,
        channelsPerFrame: Int
    ) {
        if isNonInterleaved {
            guard let leftData = buffers[0].mData else { return }
            let leftCount = Int(buffers[0].mDataByteSize) / MemoryLayout<Float>.size
            let left = leftData.assumingMemoryBound(to: Float.self)

            let frameCount: Int
            let right: UnsafeMutablePointer<Float>?
            if buffers.count >= 2, let rightData = buffers[1].mData {
                let rightCount = Int(buffers[1].mDataByteSize) / MemoryLayout<Float>.size
                frameCount = min(leftCount, rightCount)
                right = rightData.assumingMemoryBound(to: Float.self)
            } else {
                frameCount = leftCount
                right = nil
            }
            guard frameCount > 0 else { return }

            var interleaved = [Int16](repeating: 0, count: frameCount * 2)
            for i in 0..<frameCount {
                let l = Self.floatToInt16(left[i])
                let r = right.map { Self.floatToInt16($0[i]) } ?? l
                interleaved[i * 2] = l
                interleaved[i * 2 + 1] = r
            }
            accumulator.appendStereo(interleaved, frames: frameCount)
        } else {
            guard let rawData = buffers[0].mData else { return }
            let totalSamples = Int(buffers[0].mDataByteSize) / MemoryLayout<Float>.size
            let frameCount = totalSamples / channelsPerFrame
            guard frameCount > 0 else { return }
            let samples = rawData.assumingMemoryBound(to: Float.self)

            var interleaved = [Int16](repeating: 0, count: frameCount * 2)
            for i in 0..<frameCount {
                let base = i * channelsPerFrame
                let l = Self.floatToInt16(samples[base])
                let r = channelsPerFrame >= 2 ? Self.floatToInt16(samples[base + 1]) : l
                interleaved[i * 2] = l
                interleaved[i * 2 + 1] = r
            }
            accumulator.appendStereo(interleaved, frames: frameCount)
        }
    }

    private func appendInt16(
        buffers: UnsafeMutableAudioBufferListPointer,
        isNonInterleaved: Bool,
        channelsPerFrame: Int
    ) {
        if isNonInterleaved {
            guard let leftData = buffers[0].mData else { return }
            let leftCount = Int(buffers[0].mDataByteSize) / MemoryLayout<Int16>.size
            let left = leftData.assumingMemoryBound(to: Int16.self)

            let frameCount: Int
            let right: UnsafeMutablePointer<Int16>?
            if buffers.count >= 2, let rightData = buffers[1].mData {
                let rightCount = Int(buffers[1].mDataByteSize) / MemoryLayout<Int16>.size
                frameCount = min(leftCount, rightCount)
                right = rightData.assumingMemoryBound(to: Int16.self)
            } else {
                frameCount = leftCount
                right = nil
            }
            guard frameCount > 0 else { return }

            var interleaved = [Int16](repeating: 0, count: frameCount * 2)
            for i in 0..<frameCount {
                let l = left[i]
                let r = right?[i] ?? l
                interleaved[i * 2] = l
                interleaved[i * 2 + 1] = r
            }
            accumulator.appendStereo(interleaved, frames: frameCount)
        } else {
            guard let rawData = buffers[0].mData else { return }
            let totalSamples = Int(buffers[0].mDataByteSize) / MemoryLayout<Int16>.size
            let frameCount = totalSamples / channelsPerFrame
            guard frameCount > 0 else { return }
            let samples = rawData.assumingMemoryBound(to: Int16.self)

            var interleaved = [Int16](repeating: 0, count: frameCount * 2)
            for i in 0..<frameCount {
                let base = i * channelsPerFrame
                let l = samples[base]
                let r = channelsPerFrame >= 2 ? samples[base + 1] : l
                interleaved[i * 2] = l
                interleaved[i * 2 + 1] = r
            }
            accumulator.appendStereo(interleaved, frames: frameCount)
        }
    }

    @inline(__always)
    private static func floatToInt16(_ value: Float) -> Int16 {
        guard !value.isNaN else { return 0 }
        let clamped = max(-1.0, min(1.0, value))
        return Int16(clamped * 32767.0)
    }
}
