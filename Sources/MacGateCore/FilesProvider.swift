import Darwin
import Foundation

public final class FilesProvider: @unchecked Sendable {
    public init() {}

    /// Non-mutating Full Disk Access check.
    /// Probes TCC-protected paths read-only and closes immediately on success.
    public func fullDiskAccessStatus() -> PermissionStatus {
        let home = NSHomeDirectory()
        let fileProbes = [
            home + "/Library/Application Support/com.apple.TCC/TCC.db",
            home + "/Library/Safari/Bookmarks.plist"
        ]

        for path in fileProbes {
            let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC)
            if fd >= 0 {
                Darwin.close(fd)
                return .granted
            }
            let err = errno
            if err == EPERM || err == EACCES {
                return .denied
            }
            // Continue to next probe on ENOENT or other non-permission error.
        }

        let messagesPath = home + "/Library/Messages"
        if let dir = Darwin.opendir(messagesPath) {
            Darwin.closedir(dir)
            return .granted
        }
        let err = errno
        if err == EPERM || err == EACCES {
            return .denied
        }

        return .unknown
    }

    public func openFile(
        path: String,
        mode: String,
        allowWrite: Bool
    ) throws -> (fd: Int32, metadata: JSONValue) {
        let resolvedPath = try validateAndExpandPath(path)

        let flags: Int32
        switch mode {
        case "r":
            flags = O_RDONLY | O_CLOEXEC
        case "rw":
            guard allowWrite else {
                throw GateError(
                    code: "forbidden",
                    message: "Write mode disabled in config.json"
                )
            }
            flags = O_RDWR | O_CLOEXEC
        default:
            throw GateError(
                code: "invalid_params",
                message: "Invalid mode '\(mode)'; expected 'r' or 'rw'"
            )
        }

        let fd = Darwin.open(resolvedPath, flags)
        if fd < 0 {
            throw mapErrno(errno, path: resolvedPath)
        }

        var st = stat()
        if Darwin.fstat(fd, &st) != 0 {
            let err = errno
            Darwin.close(fd)
            throw mapErrno(err, path: resolvedPath)
        }

        let fileType = st.st_mode & S_IFMT
        if fileType == S_IFDIR {
            Darwin.close(fd)
            throw GateError(
                code: "is_directory",
                message: "Cannot open directory as file: \(resolvedPath)"
            )
        }

        let canonicalPath = resolveRealPath(fd: fd) ?? resolvedPath
        let isRegularFile = fileType == S_IFREG

        let metadata: JSONValue = .object([
            "path": .string(resolvedPath),
            "resolved_path": .string(canonicalPath),
            "size": .int(Int64(st.st_size)),
            "mode": .string(mode),
            "is_regular_file": .bool(isRegularFile)
        ])

        return (fd: fd, metadata: metadata)
    }

    public func readFile(
        path: String,
        offset: Int64,
        maxBytes: Int
    ) throws -> (data: Data, metadata: JSONValue) {
        guard offset >= 0 else {
            throw GateError(code: "invalid_params", message: "Offset must be >= 0")
        }

        let clampedMaxBytes = max(1, min(16 * 1024 * 1024, maxBytes))
        let (fd, openMetadata) = try openFile(path: path, mode: "r", allowWrite: false)
        defer { Darwin.close(fd) }

        var st = stat()
        if Darwin.fstat(fd, &st) != 0 {
            throw mapErrno(errno, path: path)
        }

        let size = Int64(st.st_size)
        let isRegularFile = (st.st_mode & S_IFMT) == S_IFREG
        let resolvedPath = openMetadata.objectValue?["resolved_path"]?.stringValue ?? path

        if isRegularFile && offset >= size {
            let metadata: JSONValue = .object([
                "path": .string(path),
                "resolved_path": .string(resolvedPath),
                "size": .int(size),
                "offset": .int(offset),
                "bytes_read": .int(0),
                "eof": .bool(true)
            ])
            return (data: Data(), metadata: metadata)
        }

        if offset > 0 {
            if Darwin.lseek(fd, off_t(offset), SEEK_SET) == -1 {
                throw mapErrno(errno, path: resolvedPath)
            }
        }

        let initialCapacity = isRegularFile
            ? Int(min(Int64(clampedMaxBytes), max(0, size - offset)))
            : min(clampedMaxBytes, 65_536)
        var data = Data()
        data.reserveCapacity(initialCapacity)

        let chunkSize = min(clampedMaxBytes, 65_536)
        var chunk = [UInt8](repeating: 0, count: chunkSize)

        while data.count < clampedMaxBytes {
            let want = min(chunkSize, clampedMaxBytes - data.count)
            let bytesRead = chunk.withUnsafeMutableBufferPointer { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                return Darwin.read(fd, base, want)
            }
            if bytesRead > 0 {
                data.append(contentsOf: chunk[0..<bytesRead])
            } else if bytesRead == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw mapErrno(errno, path: resolvedPath)
            }
        }

        let metadata: JSONValue = .object([
            "path": .string(path),
            "resolved_path": .string(resolvedPath),
            "size": .int(size),
            "offset": .int(offset),
            "bytes_read": .int(Int64(data.count)),
            "eof": .bool(offset + Int64(data.count) >= size)
        ])

        return (data: data, metadata: metadata)
    }

    public func listDirectory(path: String, limit: Int) throws -> JSONValue {
        let resolvedPath = try validateAndExpandPath(path)
        let clampedLimit = max(1, min(1000, limit))
        let url = URL(fileURLWithPath: resolvedPath, isDirectory: true)

        let keys: [URLResourceKey] = [
            .isDirectoryKey,
            .fileSizeKey,
            .contentModificationDateKey
        ]

        let urls: [URL]
        do {
            urls = try FileManager.default.contentsOfDirectory(
                at: url,
                includingPropertiesForKeys: keys,
                options: []
            )
        } catch {
            throw mapFileManagerError(error, path: resolvedPath)
        }

        let sorted = urls.sorted {
            $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending
        }

        let formatter = ISO8601DateFormatter()
        var entries: [JSONValue] = []
        entries.reserveCapacity(min(sorted.count, clampedLimit))

        for entryURL in sorted.prefix(clampedLimit) {
            let values = try? entryURL.resourceValues(forKeys: Set(keys))
            let isDir = values?.isDirectory ?? false
            let size = values?.fileSize ?? 0
            let mtime = values?.contentModificationDate.map { formatter.string(from: $0) }

            entries.append(.object([
                "name": .string(entryURL.lastPathComponent),
                "is_dir": .bool(isDir),
                "size": .int(Int64(size)),
                "mtime": mtime.map(JSONValue.string) ?? .null
            ]))
        }

        return .object([
            "path": .string(resolvedPath),
            "count": .int(Int64(entries.count)),
            "entries": .array(entries)
        ])
    }

    // MARK: - Helpers

    private func validateAndExpandPath(_ rawPath: String) throws -> String {
        guard !rawPath.isEmpty else {
            throw GateError(code: "invalid_params", message: "Path must not be empty")
        }
        guard !rawPath.contains("\0") else {
            throw GateError(code: "invalid_params", message: "Path must not contain NUL bytes")
        }

        let expanded = (rawPath as NSString).expandingTildeInPath
        guard expanded.hasPrefix("/") else {
            throw GateError(code: "invalid_params", message: "Path must be absolute: \(rawPath)")
        }
        return expanded
    }

    private func resolveRealPath(fd: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let result = buffer.withUnsafeMutableBufferPointer { ptr -> Int32 in
            guard let baseAddress = ptr.baseAddress else { return -1 }
            return Darwin.fcntl(fd, F_GETPATH, baseAddress)
        }
        guard result != -1 else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private func mapErrno(_ err: Int32, path: String) -> GateError {
        let detail = String(cString: Darwin.strerror(err))
        switch err {
        case EPERM, EACCES:
            return GateError(code: "permission_denied", message: "Access denied for \(path): \(detail)")
        case ENOENT:
            return GateError(code: "not_found", message: "File not found: \(path)")
        case EISDIR:
            return GateError(code: "is_directory", message: "Path is a directory: \(path)")
        case ENOTDIR:
            return GateError(code: "not_directory", message: "Not a directory: \(path)")
        default:
            return GateError(code: "io_error", message: "I/O error for \(path): \(detail)")
        }
    }

    private func mapFileManagerError(_ error: Error, path: String) -> GateError {
        let nsError = error as NSError
        if nsError.domain == NSCocoaErrorDomain {
            switch nsError.code {
            case NSFileReadNoPermissionError:
                return GateError(code: "permission_denied", message: "Access denied for \(path)")
            case NSFileReadNoSuchFileError, NSFileNoSuchFileError:
                return GateError(code: "not_found", message: "Directory not found: \(path)")
            default:
                break
            }
        }
        if nsError.domain == NSPOSIXErrorDomain {
            return mapErrno(Int32(nsError.code), path: path)
        }
        return GateError(code: "io_error", message: "Failed to list \(path): \(error.localizedDescription)")
    }
}
