import Darwin
import Foundation

/// Durable, bounded, append-only JSONL writer for redacted `AuditReceipt` records.
public final class AuditLogger: @unchecked Sendable {
    public let path: String

    private let maxBytes: Int64
    private static let maxTailReadBytes: Int64 = 1024 * 1024
    private static let readChunkBytes = 64 * 1024
    private let lock = NSLock()
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(path: String = MacGatePaths.auditLogPath, maxBytes: Int64 = 5 * 1024 * 1024) {
        self.path = path
        self.maxBytes = max(maxBytes, 1)

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        self.encoder = encoder

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        self.decoder = decoder

        let parentURL = URL(fileURLWithPath: path).deletingLastPathComponent()
        try? PeerAuthenticator.ensurePrivateDirectory(at: parentURL)
    }

    /// Appends a single redacted JSONL receipt line, rotating `audit.jsonl` to `audit.jsonl.1` when size reaches `maxBytes`.
    public func append(_ receipt: AuditReceipt) {
        lock.lock()
        defer { lock.unlock() }

        guard var line = try? encoder.encode(receipt) else {
            return
        }
        line.append(0x0A)

        let parentURL = URL(fileURLWithPath: path).deletingLastPathComponent()
        var parentStat = stat()
        if stat(parentURL.path, &parentStat) != 0 || (parentStat.st_mode & 0o777) != 0o700 {
            try? PeerAuthenticator.ensurePrivateDirectory(at: parentURL)
        }

        var fileStat = stat()
        if stat(path, &fileStat) == 0 && Int64(fileStat.st_size) >= maxBytes {
            let rotatedPath = path + ".1"
            if rename(path, rotatedPath) == 0 {
                _ = chmod(rotatedPath, 0o600)
            }
        }

        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            return
        }
        defer {
            close(fd)
        }

        var openStat = stat()
        if fstat(fd, &openStat) == 0 && (openStat.st_mode & 0o777) != 0o600 {
            _ = fchmod(fd, 0o600)
        }

        line.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var written = 0
            while written < rawBuf.count {
                let n = write(fd, base.advanced(by: written), rawBuf.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }

    /// Returns up to `limit` (clamped to `1...500`) valid receipts from the tail of `audit.jsonl`, newest first.
    public func tail(limit: Int = 50) -> [AuditReceipt] {
        let clampedLimit = min(max(limit, 1), 500)

        lock.lock()
        defer { lock.unlock() }

        let fd = open(path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else {
            return []
        }
        defer {
            close(fd)
        }

        var fileStat = stat()
        guard fstat(fd, &fileStat) == 0 else {
            return []
        }
        let fileSize = Int64(fileStat.st_size)
        guard fileSize > 0 else {
            return []
        }

        let startOffset = fileSize > Self.maxTailReadBytes ? (fileSize - Self.maxTailReadBytes) : 0
        if startOffset > 0 {
            guard lseek(fd, off_t(startOffset), SEEK_SET) >= 0 else {
                return []
            }
        }

        let bytesToRead = Int(fileSize - startOffset)
        var buffer = Data()
        buffer.reserveCapacity(bytesToRead)

        var scratch = [UInt8](repeating: 0, count: min(bytesToRead, Self.readChunkBytes))
        while buffer.count < bytesToRead {
            let remaining = bytesToRead - buffer.count
            let count = min(remaining, scratch.count)
            let n = scratch.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return read(fd, base, count)
            }
            if n > 0 {
                buffer.append(contentsOf: scratch[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                break
            }
        }

        var lines = buffer.split(separator: 0x0A, omittingEmptySubsequences: true)
        if startOffset > 0 && !lines.isEmpty {
            // Seeking into the middle of the file may land inside a line; drop the leading fragment.
            lines.removeFirst()
        }

        var results: [AuditReceipt] = []
        results.reserveCapacity(min(clampedLimit, lines.count))
        for rawLine in lines.reversed() {
            if let receipt = try? decoder.decode(AuditReceipt.self, from: Data(rawLine)) {
                results.append(receipt)
                if results.count >= clampedLimit {
                    break
                }
            }
        }
        return results
    }
}
