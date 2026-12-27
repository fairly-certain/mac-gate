import Darwin
import Foundation
import Synchronization

public final class ShmRingBuffer: @unchecked Sendable {
    public let fd: Int32
    public let slots: Int
    public let slotBytes: Int
    public let headerBytes: Int
    public let totalBytes: Int

    private let basePtr: UnsafeMutableRawPointer
    private let lock = NSLock()
    private var seq: UInt64 = 0
    private var sealed: Bool = false

    public var isSealed: Bool {
        lock.withLock { sealed }
    }

    /// Permanently prevents any further frames from being written to this ring buffer.
    public func seal() {
        lock.withLock { sealed = true }
    }

    public init(slots: Int = 4, slotBytes: Int) throws {
        let headerBytes = ShmRingConstants.headerBytes
        let maxSlots = (headerBytes - ShmRingConstants.slotMetaOffset) / ShmRingConstants.slotMetaStride
        guard slots >= 1 && slots <= maxSlots else {
            throw NSError(
                domain: "MacGate.ShmRingBuffer",
                code: Int(EINVAL),
                userInfo: [NSLocalizedDescriptionKey: "slots must be between 1 and \(maxSlots), got \(slots)"]
            )
        }
        guard slotBytes > 0 && slotBytes <= Int(UInt32.max) else {
            throw NSError(
                domain: "MacGate.ShmRingBuffer",
                code: Int(EINVAL),
                userInfo: [NSLocalizedDescriptionKey: "slotBytes must be in 1...\(UInt32.max), got \(slotBytes)"]
            )
        }

        let (payloadBytes, mulOverflow) = slots.multipliedReportingOverflow(by: slotBytes)
        guard !mulOverflow else {
            throw NSError(
                domain: "MacGate.ShmRingBuffer",
                code: Int(EOVERFLOW),
                userInfo: [NSLocalizedDescriptionKey: "ring buffer payload size overflow"]
            )
        }
        let (totalBytes, addOverflow) = headerBytes.addingReportingOverflow(payloadBytes)
        guard !addOverflow else {
            throw NSError(
                domain: "MacGate.ShmRingBuffer",
                code: Int(EOVERFLOW),
                userInfo: [NSLocalizedDescriptionKey: "ring buffer total size overflow"]
            )
        }

        let shmDir = MacGatePaths.shmDir
        try PeerAuthenticator.ensurePrivateDirectory(at: shmDir)

        let shmPath = shmDir.appendingPathComponent("ring-\(UUID().uuidString).shm").path
        let createdFD = open(shmPath, O_RDWR | O_CREAT | O_EXCL, 0o600)
        guard createdFD >= 0 else {
            throw PeerAuthenticator.posixError(errno, message: "open(\(shmPath)) failed")
        }

        if unlink(shmPath) != 0 {
            let err = errno
            close(createdFD)
            throw PeerAuthenticator.posixError(err, message: "unlink(\(shmPath)) failed")
        }

        if ftruncate(createdFD, off_t(totalBytes)) != 0 {
            let err = errno
            close(createdFD)
            throw PeerAuthenticator.posixError(err, message: "ftruncate(\(totalBytes)) failed")
        }

        let mapped = mmap(nil, totalBytes, PROT_READ | PROT_WRITE, MAP_SHARED, createdFD, 0)
        guard mapped != MAP_FAILED, let ptr = mapped else {
            let err = errno
            close(createdFD)
            throw PeerAuthenticator.posixError(err, message: "mmap(\(totalBytes)) failed")
        }

        self.fd = createdFD
        self.slots = slots
        self.slotBytes = slotBytes
        self.headerBytes = headerBytes
        self.totalBytes = totalBytes
        self.basePtr = ptr

        memset(ptr, 0, headerBytes)
        let magic = ShmRingConstants.magic
        for i in 0..<magic.count {
            ptr.storeBytes(of: magic[i], toByteOffset: i, as: UInt8.self)
        }
        ptr.storeBytes(of: ShmRingConstants.version.littleEndian, toByteOffset: 8, as: UInt32.self)
        ptr.storeBytes(of: UInt32(slots).littleEndian, toByteOffset: 12, as: UInt32.self)
        ptr.storeBytes(of: UInt32(headerBytes).littleEndian, toByteOffset: 16, as: UInt32.self)
        ptr.storeBytes(of: UInt32(slotBytes).littleEndian, toByteOffset: 20, as: UInt32.self)
        ptr.storeBytes(of: ShmRingConstants.pixelFormatBGRA.littleEndian, toByteOffset: 24, as: UInt32.self)
        ptr.storeBytes(of: UInt32(0).littleEndian, toByteOffset: 28, as: UInt32.self)
        ptr.storeBytes(of: UInt64(0).littleEndian, toByteOffset: 32, as: UInt64.self)
        atomicMemoryFence(ordering: .sequentiallyConsistent)
    }

    public func writeFrame(
        width: Int,
        height: Int,
        bytesPerRow: Int,
        sourceBase: UnsafeRawPointer,
        sourceBytesPerRow: Int,
        captureStartNs: UInt64
    ) -> RingFrameTick? {
        guard width > 0,
              height > 0,
              bytesPerRow > 0,
              sourceBytesPerRow >= bytesPerRow else {
            return nil
        }

        let (byteLen, overflow) = height.multipliedReportingOverflow(by: bytesPerRow)
        guard !overflow, byteLen <= slotBytes, byteLen <= Int(UInt32.max) else {
            return nil
        }

        lock.lock()
        defer { lock.unlock() }

        guard !sealed else {
            return nil
        }

        let nextSeq = seq &+ 1
        let slot = Int(nextSeq % UInt64(slots))
        let dstSlot = basePtr.advanced(by: headerBytes + slot * slotBytes)

        if sourceBytesPerRow == bytesPerRow {
            memcpy(dstSlot, sourceBase, byteLen)
        } else {
            for row in 0..<height {
                memcpy(
                    dstSlot.advanced(by: row * bytesPerRow),
                    sourceBase.advanced(by: row * sourceBytesPerRow),
                    bytesPerRow
                )
            }
        }

        let readyNs = MonotonicClock.uptimeNanoseconds()
        let elapsedNs = readyNs >= captureStartNs ? (readyNs - captureStartNs) : 0
        let captureToReadyUs = UInt32(min(elapsedNs / 1000, UInt64(UInt32.max)))

        let metaOffset = ShmRingConstants.slotMetaOffset + slot * ShmRingConstants.slotMetaStride
        basePtr.storeBytes(of: readyNs.littleEndian, toByteOffset: metaOffset + 8, as: UInt64.self)
        basePtr.storeBytes(of: UInt32(width).littleEndian, toByteOffset: metaOffset + 16, as: UInt32.self)
        basePtr.storeBytes(of: UInt32(height).littleEndian, toByteOffset: metaOffset + 20, as: UInt32.self)
        basePtr.storeBytes(of: UInt32(bytesPerRow).littleEndian, toByteOffset: metaOffset + 24, as: UInt32.self)
        basePtr.storeBytes(of: UInt32(byteLen).littleEndian, toByteOffset: metaOffset + 28, as: UInt32.self)
        basePtr.storeBytes(of: captureToReadyUs.littleEndian, toByteOffset: metaOffset + 32, as: UInt32.self)

        atomicMemoryFence(ordering: .releasing)
        basePtr.storeBytes(of: nextSeq.littleEndian, toByteOffset: metaOffset + 0, as: UInt64.self)

        atomicMemoryFence(ordering: .releasing)
        basePtr.storeBytes(of: nextSeq.littleEndian, toByteOffset: 32, as: UInt64.self)
        atomicMemoryFence(ordering: .sequentiallyConsistent)

        seq = nextSeq

        return RingFrameTick(
            seq: nextSeq,
            slot: slot,
            width: width,
            height: height,
            bytesPerRow: bytesPerRow,
            byteLen: byteLen,
            tsNs: readyNs,
            captureToReadyUs: captureToReadyUs
        )
    }

    public func metadataJSON(streamID: String, width: Int, height: Int, bytesPerRow: Int) -> [String: JSONValue] {
        [
            "stream_id": .string(streamID),
            "slots": .int(Int64(slots)),
            "header_bytes": .int(Int64(headerBytes)),
            "slot_bytes": .int(Int64(slotBytes)),
            "total_bytes": .int(Int64(totalBytes)),
            "width": .int(Int64(width)),
            "height": .int(Int64(height)),
            "bytes_per_row": .int(Int64(bytesPerRow)),
            "pixel_format": .string("BGRA")
        ]
    }

    deinit {
        munmap(basePtr, totalBytes)
        close(fd)
    }
}
