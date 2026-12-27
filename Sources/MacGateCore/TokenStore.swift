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
        "files", "files:read", "files:write",
        "pick"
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
        case "pick.file":
            return "pick"
        case "tokens.list", "tokens.create", "tokens.revoke", "audit.tail":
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
        if required == "pick" {
            return grantedScopes.contains("files:read") || grantedScopes.contains("files")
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

    public static func allowsApp(allowedApps: [String]?, appName: String?, bundleID: String?) -> Bool {
        guard let allowedApps else {
            return true
        }
        guard !allowedApps.isEmpty else {
            return false
        }
        let normalizedBundleID = bundleID?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedAppName = appName?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        for rawAllowed in allowedApps {
            let allowed = rawAllowed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !allowed.isEmpty else {
                continue
            }
            if let bid = normalizedBundleID, !bid.isEmpty, bid == allowed {
                return true
            }
            if let name = normalizedAppName, !name.isEmpty, name == allowed {
                return true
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

public enum TokenAuthOutcome: Sendable {
    case valid(ScopedTokenRecord)
    case notFound
    case revoked
    case expired
    case exhausted
}

public final class TokenStore: @unchecked Sendable {
    private static let tokenPrefix = "mgt_"
    private static let tokenRandomBytes = 32
    private static let maxNameLength = 64
    private static let maxTTLSeconds = 31_536_000
    private static let maxUsesLimit = 1_000_000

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
        allowedPaths: [String]? = nil,
        allowedApps: [String]? = nil,
        requireApprovalScopes: [String]? = nil,
        ttlSeconds: Int? = nil,
        maxUses: Int? = nil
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

        let normalizedApps: [String]?
        if let allowedApps {
            guard !allowedApps.isEmpty else {
                throw GateError(
                    code: "invalid_params",
                    message: "allowed_apps must not be empty when specified"
                )
            }
            var validated: [String] = []
            var seenApps: Set<String> = []
            validated.reserveCapacity(allowedApps.count)
            for rawApp in allowedApps {
                let trimmed = rawApp.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    throw GateError(
                        code: "invalid_params",
                        message: "allowed_apps entries must not be empty"
                    )
                }
                if seenApps.insert(trimmed.lowercased()).inserted {
                    validated.append(trimmed)
                }
            }
            normalizedApps = validated
        } else {
            normalizedApps = nil
        }

        let normalizedApprovalScopes: [String]?
        if let requireApprovalScopes {
            var validated: [String] = []
            var seenApproval: Set<String> = []
            validated.reserveCapacity(requireApprovalScopes.count)
            for rawScope in requireApprovalScopes {
                let scope = rawScope.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !scope.isEmpty else {
                    throw GateError(
                        code: "invalid_params",
                        message: "require_approval scope must not be empty"
                    )
                }
                guard ScopePolicy.validScopes.contains(scope) else {
                    throw GateError(
                        code: "invalid_params",
                        message: "Unknown require_approval scope '\(scope)'"
                    )
                }
                if seenApproval.insert(scope).inserted {
                    validated.append(scope)
                }
            }
            normalizedApprovalScopes = validated
        } else {
            normalizedApprovalScopes = nil
        }

        let expiresAt: Date?
        if let ttlSeconds {
            guard (1...Self.maxTTLSeconds).contains(ttlSeconds) else {
                throw GateError(
                    code: "invalid_params",
                    message: "ttl_seconds must be between 1 and \(Self.maxTTLSeconds)"
                )
            }
            expiresAt = Date().addingTimeInterval(TimeInterval(ttlSeconds))
        } else {
            expiresAt = nil
        }

        if let maxUses {
            guard (1...Self.maxUsesLimit).contains(maxUses) else {
                throw GateError(
                    code: "invalid_params",
                    message: "max_uses must be between 1 and \(Self.maxUsesLimit)"
                )
            }
        }

        let plaintext = try Self.generateScopedToken()
        let tokenHash = Self.sha256Hex(plaintext)
        let record = ScopedTokenRecord(
            name: trimmedName,
            tokenHash: tokenHash,
            scopes: normalizedScopes,
            allowedPaths: normalizedPaths,
            allowedApps: normalizedApps,
            requireApprovalScopes: normalizedApprovalScopes,
            expiresAt: expiresAt,
            maxUses: maxUses,
            usesCount: 0,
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
        try revokeTokenRecords(name: name, id: id).count
    }

    public func revokeTokenRecords(name: String?, id: String?) throws -> [ScopedTokenRecord] {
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
        var revokedRecords: [ScopedTokenRecord] = []
        for idx in records.indices {
            if records[idx].revoked {
                continue
            }
            let idMatches = normalizedID == nil || records[idx].id.lowercased() == normalizedID
            let nameMatches = normalizedName == nil || records[idx].name == normalizedName
            if idMatches && nameMatches {
                records[idx].revoked = true
                revokedRecords.append(records[idx])
            }
        }

        if !revokedRecords.isEmpty {
            do {
                try persistLocked()
            } catch {
                records = previous
                throw error
            }
        }

        return revokedRecords
    }

    public func tokenHash(forID id: String?) -> String? {
        guard let normalized = id?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !normalized.isEmpty else {
            return nil
        }
        lock.lock()
        defer { lock.unlock() }
        return records.first(where: { $0.id.lowercased() == normalized })?.tokenHash
    }

    public func authenticate(plaintext: String) -> ScopedTokenRecord? {
        if case .valid(let record) = authenticate(plaintext: plaintext, consumeUse: false) {
            return record
        }
        return nil
    }

    public func authenticate(plaintext: String, consumeUse: Bool = false) -> TokenAuthOutcome {
        guard plaintext.hasPrefix(Self.tokenPrefix) else {
            return .notFound
        }
        let candidateHash = Self.sha256Hex(plaintext)
        let now = Date()

        lock.lock()
        defer { lock.unlock() }

        var matchedIndex: Int?
        for idx in records.indices {
            if PeerAuthenticator.constantTimeEquals(candidateHash, records[idx].tokenHash) {
                matchedIndex = idx
            }
        }

        guard let idx = matchedIndex else {
            return .notFound
        }
        if records[idx].revoked {
            return .revoked
        }
        if let expiresAt = records[idx].expiresAt, now >= expiresAt {
            return .expired
        }
        if let maxUses = records[idx].maxUses, records[idx].usesCount >= maxUses {
            return .exhausted
        }

        if consumeUse, records[idx].maxUses != nil {
            records[idx].usesCount += 1
            // Keep the in-memory increment even if persistence fails so max_uses cannot be bypassed.
            try? persistLocked()
        }

        return .valid(records[idx])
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
