import Darwin
import Foundation
import Security

public final class PeerAuthenticator: @unchecked Sendable {
    public let config: GateConfig
    public let token: String
    public let tokenStore: TokenStore

    private static let solLocal: Int32 = 0
    private static let localPeerPID: Int32 = 0x002
    private static let localPeerToken: Int32 = 0x006
    private static let tokenByteCount = 32
    private static let maxProcPathBytes = 4 * Int(MAXPATHLEN)
    private static let maxProcArgsBufferBytes = 128 * 1024
    private static let maxCapturedArgs = 32
    private static let maxCapturedArgLength = 256

    private static let excludedInterpreterNames: Set<String> = [
        "bash", "zsh", "sh",
        "python", "python3",
        "node", "ruby", "perl",
        "osascript", "curl", "wget", "swift"
    ]

    private static let pythonVersionedRegex = try! NSRegularExpression(
        pattern: "^python3(\\.[0-9]+)+$"
    )
    private static let mgtTokenRegex = try! NSRegularExpression(
        pattern: "mgt_[A-Za-z0-9_-]*"
    )
    private static let bearerRegex = try! NSRegularExpression(
        pattern: "(?i)\\bbearer\\s+\\S+"
    )
    private static let querySecretRegex = try! NSRegularExpression(
        pattern: "(?i)([?&](?:token|api_key|api-key|apikey|secret|password|access_token)=)[^&\\s]+"
    )

    private static let sensitiveFlagNames: Set<String> = [
        "token", "password", "passwd", "secret",
        "api-key", "api_key", "apikey",
        "authorization", "auth-token", "auth_token",
        "access-token", "access_token", "refresh-token", "refresh_token",
        "private-key", "private_key", "bearer",
        "cookie", "credential", "credentials"
    ]

    private static let sensitiveKeyFragments: [String] = [
        "token", "secret", "password", "passwd",
        "api_key", "api-key", "apikey", "authorization",
        "private_key", "private-key", "access_key", "access-key", "bearer"
    ]

    public init(config: GateConfig, token: String, tokenStore: TokenStore) {
        self.config = config
        self.token = token
        self.tokenStore = tokenStore
    }

    public init() throws {
        let fm = FileManager.default
        let appSupportDir = MacGatePaths.appSupportDir
        try Self.ensurePrivateDirectory(at: appSupportDir, fileManager: fm)

        let configPath = MacGatePaths.configPath
        if fm.fileExists(atPath: configPath) {
            let data = try Data(contentsOf: URL(fileURLWithPath: configPath))
            let decoded = try JSONDecoder().decode(GateConfig.self, from: data)
            try Self.ensureMode(0o600, at: configPath)
            self.config = decoded
        } else {
            let detectedTeams = Self.selfTeamID().map { [$0] } ?? []
            let defaultConfig = GateConfig(allowedTeamIDs: detectedTeams)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(defaultConfig)
            try Self.writePrivateFile(at: configPath, data: data)
            self.config = defaultConfig
        }

        let tokenPath = MacGatePaths.tokenPath
        if fm.fileExists(atPath: tokenPath) {
            let raw = try String(contentsOfFile: tokenPath, encoding: .utf8)
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                throw Self.makeError(
                    domain: "MacGate.PeerAuthenticator",
                    code: Int(EINVAL),
                    message: "Token file at \(tokenPath) is empty"
                )
            }
            try Self.ensureMode(0o600, at: tokenPath)
            self.token = trimmed
        } else {
            let generated = try Self.generateHexToken(byteCount: Self.tokenByteCount)
            guard let data = (generated + "\n").data(using: .utf8) else {
                throw Self.makeError(
                    domain: "MacGate.PeerAuthenticator",
                    code: Int(EINVAL),
                    message: "Failed to encode generated token"
                )
            }
            try Self.writePrivateFile(at: tokenPath, data: data)
            self.token = generated
        }

        self.tokenStore = try TokenStore(path: MacGatePaths.tokensPath)
    }

    public func inspectPeer(fd: Int32) -> CallerIdentity {
        var pid: Int32 = -1
        var uid: UInt32 = UInt32.max
        var gid: UInt32 = UInt32.max
        var auditToken = audit_token_t()
        var hasAuditToken = false

        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        let tokenStatus = getsockopt(
            fd,
            Self.solLocal,
            Self.localPeerToken,
            &auditToken,
            &tokenLen
        )
        if tokenStatus == 0 && tokenLen == socklen_t(MemoryLayout<audit_token_t>.size) {
            hasAuditToken = true
            // audit_token_t.val layout: (auid, euid, egid, ruid, rgid, pid, asid, pidversion)
            uid = auditToken.val.1
            gid = auditToken.val.2
            pid = Int32(bitPattern: auditToken.val.5)
        } else {
            var peerPID: pid_t = -1
            var pidLen = socklen_t(MemoryLayout<pid_t>.size)
            if getsockopt(fd, Self.solLocal, Self.localPeerPID, &peerPID, &pidLen) == 0,
               pidLen == socklen_t(MemoryLayout<pid_t>.size) {
                pid = peerPID
            }

            var euid: uid_t = UInt32.max
            var egid: gid_t = UInt32.max
            if getpeereid(fd, &euid, &egid) == 0 {
                uid = euid
                gid = egid
            }
        }

        var executablePath = ""
        if pid > 0 {
            var pathBuf = [CChar](repeating: 0, count: Self.maxProcPathBytes)
            let pathLen = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
            if pathLen > 0 {
                let bytes = pathBuf.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }
                executablePath = String(decoding: bytes, as: UTF8.self)
            }
        }

        let processName: String
        if executablePath.isEmpty {
            processName = pid > 0 ? "pid-\(pid)" : "unknown"
        } else {
            processName = (executablePath as NSString).lastPathComponent
        }

        var teamID: String?
        var signingID: String?
        var cdHash: String?
        var signatureValid = false

        if hasAuditToken {
            let tokenData = withUnsafeBytes(of: auditToken) { Data($0) }
            let attrs = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
            var guestCode: SecCode?
            if SecCodeCopyGuestWithAttributes(nil, attrs, SecCSFlags(), &guestCode) == errSecSuccess,
               let guest = guestCode {
                signatureValid = SecCodeCheckValidity(guest, SecCSFlags(), nil) == errSecSuccess

                var staticCode: SecStaticCode?
                if SecCodeCopyStaticCode(guest, SecCSFlags(), &staticCode) == errSecSuccess,
                   let sCode = staticCode {
                    var infoCF: CFDictionary?
                    let flags = SecCSFlags(rawValue: UInt32(kSecCSSigningInformation))
                    if SecCodeCopySigningInformation(sCode, flags, &infoCF) == errSecSuccess,
                       let info = infoCF as? [String: Any] {
                        teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
                        signingID = info[kSecCodeInfoIdentifier as String] as? String
                        if let uniqueData = info[kSecCodeInfoUnique as String] as? Data {
                            cdHash = uniqueData.map { String(format: "%02x", $0) }.joined()
                        }
                    }
                }
            }
        }

        let parentInfo = pid > 0 ? Self.extractParentProcess(pid: pid) : (ppid: nil, path: nil, name: nil)
        let redactedArgs = pid > 0 ? Self.extractCommandLineArgs(pid: pid) : nil
        let exclusion = Self.isExcludedFromBlanketAuth(executablePath: executablePath)

        return CallerIdentity(
            pid: pid,
            uid: uid,
            gid: gid,
            executablePath: executablePath,
            processName: processName,
            teamID: teamID,
            signingID: signingID,
            cdHash: cdHash,
            signatureValid: signatureValid,
            authMethod: .denied,
            parentPID: parentInfo.ppid,
            parentPath: parentInfo.path,
            parentName: parentInfo.name,
            commandLineArgs: redactedArgs,
            isExcludedInterpreterOrTemp: exclusion.excluded,
            transport: "socket"
        )
    }

    public func authorize(caller: CallerIdentity, providedToken: String?, consumeUse: Bool = false) -> CallerIdentity {
        authorizeDetailed(caller: caller, providedToken: providedToken, consumeUse: consumeUse).caller
    }

    public func authorizeWithReason(
        caller: CallerIdentity,
        providedToken: String?,
        consumeUse: Bool = false
    ) -> (caller: CallerIdentity, denialReason: String?) {
        let detailed = authorizeDetailed(caller: caller, providedToken: providedToken, consumeUse: consumeUse)
        return (detailed.caller, detailed.denialReason)
    }

    public func authorizeDetailed(
        caller: CallerIdentity,
        providedToken: String?,
        consumeUse: Bool = false
    ) -> (caller: CallerIdentity, denialCode: String?, denialReason: String?) {
        var result = caller
        result.tokenName = nil
        result.tokenID = nil
        result.grantedScopes = []
        result.allowedPaths = nil
        result.allowedApps = nil
        result.requireApprovalScopes = nil
        result.tokenExpiresAt = nil
        result.tokenMaxUses = nil
        result.tokenUsesCount = nil

        let exclusion = Self.isExcludedFromBlanketAuth(executablePath: caller.executablePath)
        result.isExcludedInterpreterOrTemp = exclusion.excluded
        if let rawArgs = caller.commandLineArgs {
            result.commandLineArgs = Self.redactCommandLineArgs(rawArgs)
        }

        let trimmedToken = providedToken?.trimmingCharacters(in: .whitespacesAndNewlines)

        if let raw = trimmedToken, raw.hasPrefix("mgt_") {
            // Never fall back to Team ID or local UID when an explicit mgt_ token was supplied.
            guard config.allowTokenAuth else {
                result.authMethod = .denied
                return (result, "unauthorized", "Caller is not authorized")
            }
            switch tokenStore.authenticate(plaintext: raw, consumeUse: consumeUse) {
            case .valid(let record):
                result.authMethod = .token
                result.tokenName = record.name
                result.tokenID = record.id
                result.grantedScopes = record.scopes
                result.allowedPaths = record.allowedPaths
                result.allowedApps = record.allowedApps
                result.requireApprovalScopes = record.requireApprovalScopes
                result.tokenExpiresAt = record.expiresAt
                result.tokenMaxUses = record.maxUses
                result.tokenUsesCount = record.usesCount
                return (result, nil, nil)
            case .revoked:
                result.authMethod = .denied
                return (result, "unauthorized", "Token revoked")
            case .expired:
                result.authMethod = .denied
                return (result, "unauthorized", "Token expired")
            case .exhausted:
                result.authMethod = .denied
                return (result, "unauthorized", "Token max_uses exhausted")
            case .notFound:
                result.authMethod = .denied
                return (result, "unauthorized", "Caller is not authorized")
            }
        }

        if config.allowTokenAuth,
           let raw = trimmedToken,
           !raw.isEmpty,
           Self.constantTimeEquals(raw, token) {
            result.authMethod = .token
            result.tokenName = "root"
            result.grantedScopes = ["*"]
            return (result, nil, nil)
        }

        let hasNoToken = (trimmedToken == nil || trimmedToken == "")
        let teamMatches = hasNoToken
            && caller.signatureValid
            && caller.teamID.map { config.allowedTeamIDs.contains($0) } == true
        let localUIDMatches = hasNoToken
            && config.allowAllLocalUsers
            && caller.uid == getuid()

        if teamMatches || localUIDMatches {
            if exclusion.excluded {
                result.authMethod = .denied
                let reason = exclusion.reason ?? "excluded interpreter or temp directory"
                return (
                    result,
                    "interpreter_requires_scoped_token",
                    "Caller '\(caller.processName)' is excluded from blanket authorisation (\(reason)); supply an explicit scoped mgt_ token"
                )
            }
            result.authMethod = teamMatches ? .teamID : .localUID
            result.grantedScopes = ["*"]
            return (result, nil, nil)
        }

        result.authMethod = .denied
        return (result, "unauthorized", "Caller is not authorized")
    }

    // MARK: - Caller lineage & interpreter/temp-dir exclusion

    public static func extractParentProcess(pid: Int32) -> (ppid: Int32?, path: String?, name: String?) {
        guard pid > 0 else { return (nil, nil, nil) }
        var bsdInfo = proc_bsdinfo()
        let expectedSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, expectedSize)
        guard ret == expectedSize, let ppid = Int32(exactly: bsdInfo.pbi_ppid), ppid > 0 else {
            return (nil, nil, nil)
        }

        var pathBuf = [CChar](repeating: 0, count: maxProcPathBytes)
        let pathLen = proc_pidpath(ppid, &pathBuf, UInt32(pathBuf.count))
        let parentPath: String?
        if pathLen > 0 {
            let bytes = pathBuf.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }
            let decoded = String(decoding: bytes, as: UTF8.self)
            parentPath = decoded.isEmpty ? nil : decoded
        } else {
            parentPath = nil
        }
        let parentName = parentPath.map { ($0 as NSString).lastPathComponent }
        return (ppid: ppid, path: parentPath, name: parentName)
    }

    public static func extractCommandLineArgs(pid: Int32) -> [String]? {
        guard pid > 0 else { return nil }
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &size, nil, 0) == 0,
              size >= MemoryLayout<Int32>.size,
              size <= maxProcArgsBufferBytes else {
            return nil
        }

        var buffer = [UInt8](repeating: 0, count: size)
        let status = buffer.withUnsafeMutableBytes { rawBuf in
            sysctl(&mib, UInt32(mib.count), rawBuf.baseAddress, &size, nil, 0)
        }
        guard status == 0, size >= MemoryLayout<Int32>.size else {
            return nil
        }

        let data = Data(buffer.prefix(size))
        let parsed = parseProcArgs2Buffer(data, maxArgs: maxCapturedArgs, maxArgLength: maxCapturedArgLength)
        return parsed.isEmpty ? nil : redactCommandLineArgs(parsed, maxArgs: maxCapturedArgs, maxArgLength: maxCapturedArgLength)
    }

    /// Parses a macOS `KERN_PROCARGS2` buffer into argv strings (bounded by `maxArgs` and `maxArgLength`).
    public static func parseProcArgs2Buffer(
        _ data: Data,
        maxArgs: Int = 32,
        maxArgLength: Int = 256
    ) -> [String] {
        guard data.count >= MemoryLayout<Int32>.size, maxArgs > 0 else {
            return []
        }
        let bytes = [UInt8](data)
        let argc = Int(
            Int32(bytes[0])
                | (Int32(bytes[1]) << 8)
                | (Int32(bytes[2]) << 16)
                | (Int32(bytes[3]) << 24)
        )
        guard argc > 0 else { return [] }
        let limit = min(argc, maxArgs)

        var idx = MemoryLayout<Int32>.size
        // Skip exec_path C string.
        while idx < bytes.count && bytes[idx] != 0 {
            idx += 1
        }
        // Skip NUL padding between exec_path and argv[0].
        while idx < bytes.count && bytes[idx] == 0 {
            idx += 1
        }

        var args: [String] = []
        args.reserveCapacity(limit)
        while args.count < limit && idx < bytes.count {
            let start = idx
            while idx < bytes.count && bytes[idx] != 0 {
                idx += 1
            }
            let raw = String(decoding: bytes[start..<idx], as: UTF8.self)
            let clipped = raw.count > maxArgLength ? String(raw.prefix(maxArgLength)) : raw
            args.append(clipped)
            idx += 1 // Skip terminating NUL
        }
        return args
    }

    /// Redacts sensitive flag values, header values, KEY=VALUE secrets, Bearer tokens, and `mgt_` tokens.
    public static func redactCommandLineArgs(
        _ args: [String],
        maxArgs: Int = 32,
        maxArgLength: Int = 256
    ) -> [String] {
        var result: [String] = []
        result.reserveCapacity(min(args.count, maxArgs))
        var redactNext = false

        for arg in args.prefix(maxArgs) {
            if redactNext {
                result.append("[REDACTED]")
                redactNext = false
                continue
            }

            let trimmedLower = arg.trimmingCharacters(in: .whitespaces).lowercased()

            // Authorization header passed as standalone arg followed by value.
            if trimmedLower == "authorization" || trimmedLower == "authorization:" {
                result.append(arg)
                redactNext = true
                continue
            }

            // Authorization: <value> or Authorization=<value>
            if trimmedLower.hasPrefix("authorization:") || trimmedLower.hasPrefix("authorization=") {
                result.append("Authorization: [REDACTED]")
                continue
            }

            // Long/short flags like --token value, --api-key=secret, -password=secret.
            if arg.hasPrefix("-") && arg.count > 1 {
                if let eqIdx = arg.firstIndex(of: "=") {
                    let flagPart = String(arg[..<eqIdx])
                    let normalizedFlag = flagPart.drop(while: { $0 == "-" }).lowercased()
                    if sensitiveFlagNames.contains(normalizedFlag) || isSensitiveKey(normalizedFlag) {
                        result.append("\(flagPart)=[REDACTED]")
                        continue
                    }
                } else {
                    let normalizedFlag = arg.drop(while: { $0 == "-" }).lowercased()
                    if sensitiveFlagNames.contains(normalizedFlag) {
                        result.append(arg)
                        redactNext = true
                        continue
                    }
                }
            } else if let eqIdx = arg.firstIndex(of: "=") {
                let rawKey = String(arg[..<eqIdx])
                if !rawKey.isEmpty, isSensitiveKey(rawKey.lowercased()) {
                    result.append("\(rawKey)=[REDACTED]")
                    continue
                }
            }

            var sanitized = redactInlineSecrets(in: arg)
            if sanitized.count > maxArgLength {
                sanitized = String(sanitized.prefix(maxArgLength))
            }
            result.append(sanitized)
        }
        return result
    }

    private static func isSensitiveKey(_ lowercasedKey: String) -> Bool {
        sensitiveKeyFragments.contains { lowercasedKey.contains($0) }
    }

    private static func redactInlineSecrets(in input: String) -> String {
        var out = input
        out = mgtTokenRegex.stringByReplacingMatches(
            in: out,
            range: NSRange(out.startIndex..., in: out),
            withTemplate: "mgt_[REDACTED]"
        )
        out = bearerRegex.stringByReplacingMatches(
            in: out,
            range: NSRange(out.startIndex..., in: out),
            withTemplate: "Bearer [REDACTED]"
        )
        out = querySecretRegex.stringByReplacingMatches(
            in: out,
            range: NSRange(out.startIndex..., in: out),
            withTemplate: "$1[REDACTED]"
        )
        return out
    }

    public static func resolveCanonicalExecutablePath(_ rawPath: String) -> String {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if let resolvedCStr = realpath(trimmed, nil) {
            defer { free(resolvedCStr) }
            return stripTrailingSlash(String(cString: resolvedCStr))
        }
        if let canonical = ScopePolicy.canonicalizePath(trimmed) {
            return canonical
        }
        return stripTrailingSlash(URL(fileURLWithPath: trimmed).standardizedFileURL.path)
    }

    public static func isExcludedFromBlanketAuth(executablePath: String) -> (excluded: Bool, reason: String?) {
        let trimmed = executablePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return (false, nil)
        }

        let standardizedOriginal = stripTrailingSlash(URL(fileURLWithPath: trimmed).standardizedFileURL.path)
        let resolvedPath = resolveCanonicalExecutablePath(trimmed)

        let candidates = (resolvedPath == standardizedOriginal || resolvedPath.isEmpty)
            ? [standardizedOriginal]
            : [standardizedOriginal, resolvedPath]

        for candidate in candidates {
            let basename = (candidate as NSString).lastPathComponent.lowercased()
            if isExcludedInterpreterBasename(basename) {
                return (true, "interpreter '\(basename)'")
            }
        }

        let homeDir = NSHomeDirectory()
        let rawExcludedDirs = [
            "/tmp",
            "/private/tmp",
            (homeDir as NSString).appendingPathComponent("Downloads"),
            (homeDir as NSString).appendingPathComponent("Desktop")
        ]
        var excludedPrefixes: [String] = []
        for dir in rawExcludedDirs {
            let std = stripTrailingSlash(URL(fileURLWithPath: dir).standardizedFileURL.path)
            if !excludedPrefixes.contains(std) {
                excludedPrefixes.append(std)
            }
            let canon = resolveCanonicalExecutablePath(dir)
            if !canon.isEmpty && !excludedPrefixes.contains(canon) {
                excludedPrefixes.append(canon)
            }
        }

        for candidate in candidates {
            for prefix in excludedPrefixes {
                if candidate == prefix || candidate.hasPrefix(prefix + "/") {
                    return (true, "untrusted directory '\(prefix)'")
                }
            }
        }

        return (false, nil)
    }

    private static func isExcludedInterpreterBasename(_ lowercasedName: String) -> Bool {
        if excludedInterpreterNames.contains(lowercasedName) {
            return true
        }
        let range = NSRange(lowercasedName.startIndex..., in: lowercasedName)
        return pythonVersionedRegex.firstMatch(in: lowercasedName, range: range) != nil
    }

    private static func stripTrailingSlash(_ path: String) -> String {
        var out = path
        while out.count > 1 && out.hasSuffix("/") {
            out.removeLast()
        }
        return out.isEmpty ? "/" : out
    }

    static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        guard !a.isEmpty, !b.isEmpty else {
            return false
        }
        var diff = a.count ^ b.count
        let count = max(a.count, b.count)
        for i in 0..<count {
            let av: UInt8 = i < a.count ? a[i] : 0
            let bv: UInt8 = i < b.count ? b[i] : 0
            diff |= Int(av ^ bv)
        }
        return diff == 0
    }

    private static func generateHexToken(byteCount: Int) throws -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        guard status == errSecSuccess else {
            throw makeError(
                domain: "MacGate.PeerAuthenticator",
                code: Int(status),
                message: "SecRandomCopyBytes failed with status \(status)"
            )
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func ensurePrivateDirectory(at url: URL, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try ensureMode(0o700, at: url.path)
    }

    static func ensureMode(_ mode: mode_t, at path: String) throws {
        if chmod(path, mode) != 0 {
            let err = errno
            throw posixError(err, message: "chmod(\(path), \(String(mode, radix: 8))) failed")
        }
    }

    static func writePrivateFile(at path: String, data: Data) throws {
        let parent = (path as NSString).deletingLastPathComponent
        let tempPath = (parent as NSString).appendingPathComponent(".tmp-\(UUID().uuidString)")
        let fd = open(tempPath, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else {
            throw posixError(errno, message: "open(\(tempPath)) failed")
        }

        var cleanupTemp = true
        defer {
            close(fd)
            if cleanupTemp {
                _ = unlink(tempPath)
            }
        }

        try ensureMode(0o600, at: tempPath)

        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var written = 0
            while written < rawBuf.count {
                let n = write(fd, base.advanced(by: written), rawBuf.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    throw posixError(errno, message: "write(\(tempPath)) failed")
                }
            }
        }

        if rename(tempPath, path) != 0 {
            throw posixError(errno, message: "rename(\(tempPath), \(path)) failed")
        }
        cleanupTemp = false
    }

    static func selfTeamID() -> String? {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess, let staticCode else {
            return nil
        }
        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any],
              let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
              !teamID.isEmpty else {
            return nil
        }
        return teamID
    }

    static func posixError(_ code: Int32, message: String) -> NSError {
        let reason = String(cString: strerror(code))
        return NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(code),
            userInfo: [NSLocalizedDescriptionKey: "\(message): \(reason)"]
        )
    }

    private static func makeError(domain: String, code: Int, message: String) -> NSError {
        NSError(domain: domain, code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
