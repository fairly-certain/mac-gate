import CryptoKit
import Darwin
import Foundation
import Security

public enum ScopePolicy {
    static let validScopes: Set<String> = [
        "*",
        "status",
        "camera", "camera:snap", "camera:stream",
        "screen", "screen:snap", "screen:stream",
        "audio", "audio:mic", "audio:system",
        "ax", "ax:read", "ax:write",
        "automation",
        "files", "files:read", "files:write"
    ]

    private static let fullParentPrefixes: Set<String> = ["camera", "screen", "audio", "ax"]

    public static func requiredScope(for op: String, params: [String: JSONValue]) -> String {
        switch op {
        case "status", "stream.stop":
            return "status"
        case "camera.list", "camera.snap":
            return "camera:snap"
        case "camera.stream.start":
            return "camera:stream"
        case "screen.displays", "screen.snap":
            return "screen:snap"
        case "screen.stream.start":
            return "screen:stream"
        case "audio.devices":
            return "audio:mic"
        case "audio.record":
            return params["source"]?.stringValue?.lowercased() == "system" ? "audio:system" : "audio:mic"
        case "ax.focused", "ax.windows":
            return "ax:read"
        case "ax.action", "ax.click", "ax.type", "ax.hotkey":
            return "ax:write"
        case "automation.run":
            return "automation"
        case "files.list", "files.read":
            return "files:read"
        case "files.open":
            return params["mode"]?.stringValue?.lowercased() == "rw" ? "files:write" : "files:read"
        case "tokens.list", "tokens.create", "tokens.revoke":
            return "*"
        default:
            return "*"
        }
    }

    public static func allows(grantedScopes: [String], required: String) -> Bool {
        if required == "status" && !grantedScopes.isEmpty {
            return true
        }
        if grantedScopes.contains("*") {
            return true
        }
        if grantedScopes.contains(required) {
            return true
        }
        if let colonIndex = required.firstIndex(of: ":") {
            let prefix = String(required[..<colonIndex])
            if fullParentPrefixes.contains(prefix) {
                return grantedScopes.contains(prefix)
            }
            if required == "files:read" {
                return grantedScopes.contains("files")
            }
        }
        return false
    }

    public static func allowsPath(allowedPaths: [String]?, targetPath: String) -> Bool {
        guard let allowedPaths else {
            return true
        }
        guard !allowedPaths.isEmpty else {
            return false
        }
        guard let resolvedTarget = canonicalizePath(targetPath) else {
            return false
        }
        for allowed in allowedPaths {
            guard let resolvedPrefix = canonicalizePath(allowed) else {
                continue
            }
            if resolvedTarget == resolvedPrefix {
                return true
            }
            let boundary = resolvedPrefix == "/" ? "/" : resolvedPrefix + "/"
            if resolvedTarget.hasPrefix(boundary) {
                return true
            }
        }
        return false
    }

    static func canonicalizePath(_ rawPath: String) -> String? {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("\0") else {
            return nil
        }
        let expanded = (trimmed as NSString).expandingTildeInPath
        guard expanded.hasPrefix("/") else {
            return nil
        }

        let standardizedURL = URL(fileURLWithPath: expanded).standardizedFileURL
        let fm = FileManager.default
        if fm.fileExists(atPath: standardizedURL.path) {
            return stripTrailingSlash(standardizedURL.resolvingSymlinksInPath().path)
        }

        // Walk up to the deepest existing ancestor so symlinks in parent directories
        // are resolved even when the target path does not yet exist.
        var current = standardizedURL
        var tailComponents: [String] = []
        while current.path != "/" && !fm.fileExists(atPath: current.path) {
            tailComponents.append(current.lastPathComponent)
            current = current.deletingLastPathComponent()
        }

        var resolved = current.resolvingSymlinksInPath()
        for component in tailComponents.reversed() {
            resolved.appendPathComponent(component)
        }
        return stripTrailingSlash(resolved.standardizedFileURL.path)
    }

    private static func stripTrailingSlash(_ path: String) -> String {
        var result = path
        while result.count > 1 && result.hasSuffix("/") {
            result.removeLast()
        }
        return result.isEmpty ? "/" : result
    }
}

public final class TokenStore: @unchecked Sendable {
    private static let tokenPrefix = "mgt_"
    private static let tokenRandomBytes = 32
    private static let maxNameLength = 64

    private let path: String
    private let lock = NSLock()
    private var records: [ScopedTokenRecord] = []

    public init(path: String = MacGatePaths.tokensPath) throws {
        self.path = path
        let fm = FileManager.default
        let parentURL = URL(fileURLWithPath: path).deletingLastPathComponent()
        try PeerAuthenticator.ensurePrivateDirectory(at: parentURL, fileManager: fm)

        if fm.fileExists(atPath: path) {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            self.records = try decoder.decode([ScopedTokenRecord].self, from: data)
            try PeerAuthenticator.ensureMode(0o600, at: path)
        } else {
            self.records = []
        }
    }

    public func listTokens() -> [ScopedTokenInfo] {
        lock.lock()
        defer { lock.unlock() }
        return records.map(ScopedTokenInfo.init(from:))
    }

    public func createToken(
        name: String,
        scopes: [String],
        allowedPaths: [String]?
    ) throws -> (plaintext: String, info: ScopedTokenInfo) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw GateError(code: "invalid_params", message: "Token name must not be empty")
        }
        guard trimmedName.count <= Self.maxNameLength else {
            throw GateError(
                code: "invalid_params",
                message: "Token name must be at most \(Self.maxNameLength) characters"
            )
        }

        guard !scopes.isEmpty else {
            throw GateError(code: "invalid_params", message: "Token scopes must not be empty")
        }

        var normalizedScopes: [String] = []
        var seenScopes: Set<String> = []
        for rawScope in scopes {
            let scope = rawScope.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !scope.isEmpty else {
                throw GateError(code: "invalid_params", message: "Scope must not be empty")
            }
            guard ScopePolicy.validScopes.contains(scope) else {
                throw GateError(code: "invalid_params", message: "Unknown scope '\(scope)'")
            }
            if seenScopes.insert(scope).inserted {
                normalizedScopes.append(scope)
            }
        }

        let normalizedPaths: [String]?
        if let allowedPaths {
            var validated: [String] = []
            validated.reserveCapacity(allowedPaths.count)
            for rawPath in allowedPaths {
                guard let canonical = ScopePolicy.canonicalizePath(rawPath) else {
                    throw GateError(
                        code: "invalid_params",
                        message: "Allowed path must be a valid absolute path: '\(rawPath)'"
                    )
                }
                validated.append(canonical)
            }
            normalizedPaths = validated
        } else {
            normalizedPaths = nil
        }

        let plaintext = try Self.generateScopedToken()
        let tokenHash = Self.sha256Hex(plaintext)
        let record = ScopedTokenRecord(
            name: trimmedName,
            tokenHash: tokenHash,
            scopes: normalizedScopes,
            allowedPaths: normalizedPaths,
            createdAt: Date(),
            revoked: false
        )

        lock.lock()
        defer { lock.unlock() }
        records.append(record)
        do {
            try persistLocked()
        } catch {
            records.removeLast()
            throw error
        }

        return (plaintext: plaintext, info: ScopedTokenInfo(from: record))
    }

    public func revokeToken(name: String?, id: String?) throws -> Int {
        let trimmedName = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedName = (trimmedName?.isEmpty == false) ? trimmedName : nil
        let trimmedID = id?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedID = (trimmedID?.isEmpty == false) ? trimmedID?.lowercased() : nil

        guard normalizedName != nil || normalizedID != nil else {
            throw GateError(
                code: "invalid_params",
                message: "At least one of 'name' or 'id' is required to revoke a token"
            )
        }

        lock.lock()
        defer { lock.unlock() }

        let previous = records
        var revokedCount = 0
        for idx in records.indices {
            if records[idx].revoked {
                continue
            }
            let idMatches = normalizedID == nil || records[idx].id.lowercased() == normalizedID
            let nameMatches = normalizedName == nil || records[idx].name == normalizedName
            if idMatches && nameMatches {
                records[idx].revoked = true
                revokedCount += 1
            }
        }

        if revokedCount > 0 {
            do {
                try persistLocked()
            } catch {
                records = previous
                throw error
            }
        }

        return revokedCount
    }

    public func authenticate(plaintext: String) -> ScopedTokenRecord? {
        guard plaintext.hasPrefix(Self.tokenPrefix) else {
            return nil
        }
        let candidateHash = Self.sha256Hex(plaintext)

        lock.lock()
        defer { lock.unlock() }

        var matched: ScopedTokenRecord?
        for record in records {
            if PeerAuthenticator.constantTimeEquals(candidateHash, record.tokenHash), !record.revoked {
                matched = record
            }
        }
        return matched
    }

    private func persistLocked() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(records)
        try PeerAuthenticator.writePrivateFile(at: path, data: data)
    }

    private static func generateScopedToken() throws -> String {
        var bytes = [UInt8](repeating: 0, count: tokenRandomBytes)
        let status = SecRandomCopyBytes(kSecRandomDefault, tokenRandomBytes, &bytes)
        guard status == errSecSuccess else {
            throw NSError(
                domain: "MacGate.TokenStore",
                code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "SecRandomCopyBytes failed with status \(status)"]
            )
        }
        return tokenPrefix + bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func sha256Hex(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
