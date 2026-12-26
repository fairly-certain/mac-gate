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
            authMethod: .denied
        )
    }

    public func authorize(caller: CallerIdentity, providedToken: String?, consumeUse: Bool = false) -> CallerIdentity {
        authorizeWithReason(caller: caller, providedToken: providedToken, consumeUse: consumeUse).caller
    }

    public func authorizeWithReason(
        caller: CallerIdentity,
        providedToken: String?,
        consumeUse: Bool = false
    ) -> (caller: CallerIdentity, denialReason: String?) {
        var result = caller
        result.tokenName = nil
        result.grantedScopes = []
        result.allowedPaths = nil
        result.allowedApps = nil
        result.requireApprovalScopes = nil
        result.tokenExpiresAt = nil
        result.tokenMaxUses = nil
        result.tokenUsesCount = nil

        let trimmedToken = providedToken?.trimmingCharacters(in: .whitespacesAndNewlines)

        if let raw = trimmedToken, raw.hasPrefix("mgt_") {
            // Never fall back to Team ID or local UID when an explicit mgt_ token was supplied.
            guard config.allowTokenAuth else {
                result.authMethod = .denied
                return (result, "Caller is not authorized")
            }
            switch tokenStore.authenticate(plaintext: raw, consumeUse: consumeUse) {
            case .valid(let record):
                result.authMethod = .token
                result.tokenName = record.name
                result.grantedScopes = record.scopes
                result.allowedPaths = record.allowedPaths
                result.allowedApps = record.allowedApps
                result.requireApprovalScopes = record.requireApprovalScopes
                result.tokenExpiresAt = record.expiresAt
                result.tokenMaxUses = record.maxUses
                result.tokenUsesCount = record.usesCount
                return (result, nil)
            case .revoked:
                result.authMethod = .denied
                return (result, "Token revoked")
            case .expired:
                result.authMethod = .denied
                return (result, "Token expired")
            case .exhausted:
                result.authMethod = .denied
                return (result, "Token max_uses exhausted")
            case .notFound:
                result.authMethod = .denied
                return (result, "Caller is not authorized")
            }
        }

        if config.allowTokenAuth,
           let raw = trimmedToken,
           !raw.isEmpty,
           Self.constantTimeEquals(raw, token) {
            result.authMethod = .token
            result.tokenName = "root"
            result.grantedScopes = ["*"]
            return (result, nil)
        } else if (trimmedToken == nil || trimmedToken == ""),
                  caller.signatureValid,
                  let team = caller.teamID,
                  config.allowedTeamIDs.contains(team) {
            result.authMethod = .teamID
            result.grantedScopes = ["*"]
            return (result, nil)
        } else if config.allowAllLocalUsers,
                  caller.uid == getuid(),
                  (trimmedToken == nil || trimmedToken == "") {
            result.authMethod = .localUID
            result.grantedScopes = ["*"]
            return (result, nil)
        } else {
            result.authMethod = .denied
            return (result, "Caller is not authorized")
        }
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
