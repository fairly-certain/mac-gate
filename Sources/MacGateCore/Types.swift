import Foundation

public enum MacGatePaths {
    public static var appSupportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("mac-gate", isDirectory: true)
    }

    public static var socketPath: String {
        if let env = ProcessInfo.processInfo.environment["MAC_GATE_SOCKET"], !env.isEmpty {
            return env
        }
        return appSupportDir.appendingPathComponent("gate.sock").path
    }

    public static var tokenPath: String {
        appSupportDir.appendingPathComponent("token").path
    }

    public static var tokensPath: String {
        appSupportDir.appendingPathComponent("tokens.json").path
    }

    public static var auditLogPath: String {
        appSupportDir.appendingPathComponent("audit.jsonl").path
    }

    public static var configPath: String {
        appSupportDir.appendingPathComponent("config.json").path
    }

    public static var shmDir: URL {
        appSupportDir.appendingPathComponent("shm", isDirectory: true)
    }
}

public enum MacGateBuildInfo {
    public static var version: String {
        if let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
           !v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return v
        }
        return "0.2.0"
    }
}

public enum AuthMethod: String, Codable, Sendable {
    case teamID = "team_id"
    case token = "token"
    case localUID = "local_uid"
    case denied = "denied"
}

public struct CallerIdentity: Codable, Sendable {
    public let pid: Int32
    public let uid: UInt32
    public let gid: UInt32
    public let executablePath: String
    public let processName: String
    public let teamID: String?
    public let signingID: String?
    public let cdHash: String?
    public let signatureValid: Bool
    public var authMethod: AuthMethod
    public var tokenName: String?
    public var grantedScopes: [String]
    public var allowedPaths: [String]?
    public var allowedApps: [String]?
    public var requireApprovalScopes: [String]?
    public var tokenExpiresAt: Date?
    public var tokenMaxUses: Int?
    public var tokenUsesCount: Int?
    public var tokenID: String?
    public var parentPID: Int32?
    public var parentPath: String?
    public var parentName: String?
    public var commandLineArgs: [String]?
    public var isExcludedInterpreterOrTemp: Bool?
    public var transport: String?

    public init(
        pid: Int32,
        uid: UInt32,
        gid: UInt32,
        executablePath: String,
        processName: String,
        teamID: String?,
        signingID: String?,
        cdHash: String?,
        signatureValid: Bool,
        authMethod: AuthMethod = .denied,
        tokenName: String? = nil,
        grantedScopes: [String] = [],
        allowedPaths: [String]? = nil,
        allowedApps: [String]? = nil,
        requireApprovalScopes: [String]? = nil,
        tokenExpiresAt: Date? = nil,
        tokenMaxUses: Int? = nil,
        tokenUsesCount: Int? = nil,
        tokenID: String? = nil,
        parentPID: Int32? = nil,
        parentPath: String? = nil,
        parentName: String? = nil,
        commandLineArgs: [String]? = nil,
        isExcludedInterpreterOrTemp: Bool? = nil,
        transport: String? = nil
    ) {
        self.pid = pid
        self.uid = uid
        self.gid = gid
        self.executablePath = executablePath
        self.processName = processName
        self.teamID = teamID
        self.signingID = signingID
        self.cdHash = cdHash
        self.signatureValid = signatureValid
        self.authMethod = authMethod
        self.tokenName = tokenName
        self.grantedScopes = grantedScopes
        self.allowedPaths = allowedPaths
        self.allowedApps = allowedApps
        self.requireApprovalScopes = requireApprovalScopes
        self.tokenExpiresAt = tokenExpiresAt
        self.tokenMaxUses = tokenMaxUses
        self.tokenUsesCount = tokenUsesCount
        self.tokenID = tokenID
        self.parentPID = parentPID
        self.parentPath = parentPath
        self.parentName = parentName
        self.commandLineArgs = commandLineArgs
        self.isExcludedInterpreterOrTemp = isExcludedInterpreterOrTemp
        self.transport = transport
    }

    enum CodingKeys: String, CodingKey {
        case pid, uid, gid, transport
        case executablePath = "executable_path"
        case processName = "process_name"
        case teamID = "team_id"
        case signingID = "signing_id"
        case cdHash = "cd_hash"
        case signatureValid = "signature_valid"
        case authMethod = "auth_method"
        case tokenName = "token_name"
        case tokenID = "token_id"
        case grantedScopes = "granted_scopes"
        case allowedPaths = "allowed_paths"
        case allowedApps = "allowed_apps"
        case requireApprovalScopes = "require_approval_scopes"
        case tokenExpiresAt = "token_expires_at"
        case tokenMaxUses = "token_max_uses"
        case tokenUsesCount = "token_uses_count"
        case parentPID = "parent_pid"
        case parentPath = "parent_path"
        case parentName = "parent_name"
        case commandLineArgs = "argv"
        case isExcludedInterpreterOrTemp = "excluded_from_blanket_auth"
    }
}

public struct ScopedTokenRecord: Codable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let tokenHash: String
    public let scopes: [String]
    public let allowedPaths: [String]?
    public let allowedApps: [String]?
    public let requireApprovalScopes: [String]?
    public let expiresAt: Date?
    public let maxUses: Int?
    public var usesCount: Int
    public let createdAt: Date
    public var revoked: Bool

    public init(
        id: String = UUID().uuidString.lowercased(),
        name: String,
        tokenHash: String,
        scopes: [String],
        allowedPaths: [String]? = nil,
        allowedApps: [String]? = nil,
        requireApprovalScopes: [String]? = nil,
        expiresAt: Date? = nil,
        maxUses: Int? = nil,
        usesCount: Int = 0,
        createdAt: Date = Date(),
        revoked: Bool = false
    ) {
        self.id = id
        self.name = name
        self.tokenHash = tokenHash
        self.scopes = scopes
        self.allowedPaths = allowedPaths
        self.allowedApps = allowedApps
        self.requireApprovalScopes = requireApprovalScopes
        self.expiresAt = expiresAt
        self.maxUses = maxUses
        self.usesCount = usesCount
        self.createdAt = createdAt
        self.revoked = revoked
    }

    enum CodingKeys: String, CodingKey {
        case id, name, scopes, revoked
        case tokenHash = "token_hash"
        case allowedPaths = "allowed_paths"
        case allowedApps = "allowed_apps"
        case requireApprovalScopes = "require_approval_scopes"
        case expiresAt = "expires_at"
        case maxUses = "max_uses"
        case usesCount = "uses_count"
        case createdAt = "created_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.name = try c.decode(String.self, forKey: .name)
        self.tokenHash = try c.decode(String.self, forKey: .tokenHash)
        self.scopes = try c.decode([String].self, forKey: .scopes)
        self.allowedPaths = try c.decodeIfPresent([String].self, forKey: .allowedPaths)
        self.allowedApps = try c.decodeIfPresent([String].self, forKey: .allowedApps)
        self.requireApprovalScopes = try c.decodeIfPresent([String].self, forKey: .requireApprovalScopes)
        self.expiresAt = try c.decodeIfPresent(Date.self, forKey: .expiresAt)
        self.maxUses = try c.decodeIfPresent(Int.self, forKey: .maxUses)
        self.usesCount = try c.decodeIfPresent(Int.self, forKey: .usesCount) ?? 0
        self.createdAt = try c.decode(Date.self, forKey: .createdAt)
        self.revoked = try c.decodeIfPresent(Bool.self, forKey: .revoked) ?? false
    }
}

public struct ScopedTokenInfo: Codable, Sendable, Identifiable, Equatable {
    public let id: String
    public let name: String
    public let scopes: [String]
    public let allowedPaths: [String]?
    public let allowedApps: [String]?
    public let requireApprovalScopes: [String]?
    public let expiresAt: Date?
    public let maxUses: Int?
    public let usesCount: Int
    public let createdAt: Date
    public let revoked: Bool

    public init(from record: ScopedTokenRecord) {
        self.id = record.id
        self.name = record.name
        self.scopes = record.scopes
        self.allowedPaths = record.allowedPaths
        self.allowedApps = record.allowedApps
        self.requireApprovalScopes = record.requireApprovalScopes
        self.expiresAt = record.expiresAt
        self.maxUses = record.maxUses
        self.usesCount = record.usesCount
        self.createdAt = record.createdAt
        self.revoked = record.revoked
    }

    public init(
        id: String,
        name: String,
        scopes: [String],
        allowedPaths: [String]?,
        allowedApps: [String]? = nil,
        requireApprovalScopes: [String]? = nil,
        expiresAt: Date? = nil,
        maxUses: Int? = nil,
        usesCount: Int = 0,
        createdAt: Date,
        revoked: Bool
    ) {
        self.id = id
        self.name = name
        self.scopes = scopes
        self.allowedPaths = allowedPaths
        self.allowedApps = allowedApps
        self.requireApprovalScopes = requireApprovalScopes
        self.expiresAt = expiresAt
        self.maxUses = maxUses
        self.usesCount = usesCount
        self.createdAt = createdAt
        self.revoked = revoked
    }

    enum CodingKeys: String, CodingKey {
        case id, name, scopes, revoked
        case allowedPaths = "allowed_paths"
        case allowedApps = "allowed_apps"
        case requireApprovalScopes = "require_approval_scopes"
        case expiresAt = "expires_at"
        case maxUses = "max_uses"
        case usesCount = "uses_count"
        case createdAt = "created_at"
    }
}

public struct AuditReceipt: Codable, Sendable, Identifiable {
    public let id: String
    public let ts: Date
    public let op: String
    public let callerProcess: String
    public let callerPID: Int32
    public let authMethod: AuthMethod
    public let tokenName: String?
    public let signingID: String?
    public let scope: String
    public let target: String?
    public let ok: Bool
    public let errorCode: String?
    public let durationMs: Double
    public let parentPath: String?
    public let teamID: String?
    public let signatureValid: Bool?
    public let argv: [String]?

    public init(
        id: String = UUID().uuidString.lowercased(),
        ts: Date = Date(),
        op: String,
        callerProcess: String,
        callerPID: Int32,
        authMethod: AuthMethod,
        tokenName: String? = nil,
        signingID: String? = nil,
        scope: String,
        target: String? = nil,
        ok: Bool,
        errorCode: String? = nil,
        durationMs: Double,
        parentPath: String? = nil,
        teamID: String? = nil,
        signatureValid: Bool? = nil,
        argv: [String]? = nil
    ) {
        self.id = id
        self.ts = ts
        self.op = op
        self.callerProcess = callerProcess
        self.callerPID = callerPID
        self.authMethod = authMethod
        self.tokenName = tokenName
        self.signingID = signingID
        self.scope = scope
        self.target = target
        self.ok = ok
        self.errorCode = errorCode
        self.durationMs = durationMs
        self.parentPath = parentPath
        self.teamID = teamID
        self.signatureValid = signatureValid
        self.argv = argv
    }

    enum CodingKeys: String, CodingKey {
        case id, ts, op, scope, target, ok, argv
        case callerProcess = "caller_process"
        case callerPID = "caller_pid"
        case authMethod = "auth_method"
        case tokenName = "token_name"
        case signingID = "signing_id"
        case errorCode = "error_code"
        case durationMs = "duration_ms"
        case parentPath = "parent_path"
        case teamID = "team_id"
        case signatureValid = "signature_valid"
    }
}

public struct GateConfig: Codable, Sendable {
    public var allowedTeamIDs: [String]
    public var allowTokenAuth: Bool
    public var allowAllLocalUsers: Bool
    public var allowFileWrite: Bool
    public var enableHTTPBridge: Bool
    public var httpPort: UInt16

    public init(
        allowedTeamIDs: [String] = [],
        allowTokenAuth: Bool = true,
        allowAllLocalUsers: Bool = false,
        allowFileWrite: Bool = false,
        enableHTTPBridge: Bool = true,
        httpPort: UInt16 = 7337
    ) {
        self.allowedTeamIDs = allowedTeamIDs
        self.allowTokenAuth = allowTokenAuth
        self.allowAllLocalUsers = allowAllLocalUsers
        self.allowFileWrite = allowFileWrite
        self.enableHTTPBridge = enableHTTPBridge
        self.httpPort = httpPort
    }

    enum CodingKeys: String, CodingKey {
        case allowedTeamIDs = "allowed_team_ids"
        case allowTokenAuth = "allow_token_auth"
        case allowAllLocalUsers = "allow_all_local_users"
        case allowFileWrite = "allow_file_write"
        case enableHTTPBridge = "enable_http_bridge"
        case httpPort = "http_port"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.allowedTeamIDs = try c.decodeIfPresent([String].self, forKey: .allowedTeamIDs) ?? []
        self.allowTokenAuth = try c.decodeIfPresent(Bool.self, forKey: .allowTokenAuth) ?? true
        self.allowAllLocalUsers = try c.decodeIfPresent(Bool.self, forKey: .allowAllLocalUsers) ?? false
        self.allowFileWrite = try c.decodeIfPresent(Bool.self, forKey: .allowFileWrite) ?? false
        self.enableHTTPBridge = try c.decodeIfPresent(Bool.self, forKey: .enableHTTPBridge) ?? true
        self.httpPort = try c.decodeIfPresent(UInt16.self, forKey: .httpPort) ?? 7337
    }
}

public enum PermissionStatus: String, Codable, Sendable {
    case granted
    case denied
    case notDetermined = "not_determined"
    case restricted
    case unknown
}

public enum LoginItemState: String, Codable, Sendable {
    case enabled
    case notRegistered = "not_registered"
    case requiresApproval = "requires_approval"
    case unavailable
}

public struct PermissionSnapshot: Codable, Sendable {
    public var camera: PermissionStatus
    public var microphone: PermissionStatus
    public var screenRecording: PermissionStatus
    public var accessibility: PermissionStatus
    public var fullDiskAccess: PermissionStatus

    public init(
        camera: PermissionStatus = .unknown,
        microphone: PermissionStatus = .unknown,
        screenRecording: PermissionStatus = .unknown,
        accessibility: PermissionStatus = .unknown,
        fullDiskAccess: PermissionStatus = .unknown
    ) {
        self.camera = camera
        self.microphone = microphone
        self.screenRecording = screenRecording
        self.accessibility = accessibility
        self.fullDiskAccess = fullDiskAccess
    }

    enum CodingKeys: String, CodingKey {
        case camera
        case microphone
        case screenRecording = "screen_recording"
        case accessibility
        case fullDiskAccess = "full_disk_access"
    }
}

public struct RequestLogEntry: Identifiable, Codable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let op: String
    public let callerName: String
    public let callerPID: Int32
    public let authMethod: AuthMethod
    public let tokenName: String?
    public let ok: Bool
    public let detail: String
    public let durationMs: Double

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        op: String,
        callerName: String,
        callerPID: Int32,
        authMethod: AuthMethod,
        tokenName: String? = nil,
        ok: Bool,
        detail: String,
        durationMs: Double
    ) {
        self.id = id
        self.timestamp = timestamp
        self.op = op
        self.callerName = callerName
        self.callerPID = callerPID
        self.authMethod = authMethod
        self.tokenName = tokenName
        self.ok = ok
        self.detail = detail
        self.durationMs = durationMs
    }
}

public enum JSONValue: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let b):
            try container.encode(b)
        case .int(let i):
            try container.encode(i)
        case .double(let d):
            try container.encode(d)
        case .string(let s):
            try container.encode(s)
        case .array(let arr):
            try container.encode(arr)
        case .object(let obj):
            try container.encode(obj)
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var intValue: Int? {
        switch self {
        case .int(let i):
            return Int(exactly: i)
        case .double(let d):
            guard d.isFinite else { return nil }
            return Int(exactly: d)
        default:
            return nil
        }
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let d): return d
        case .int(let i): return Double(i)
        default: return nil
        }
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public var arrayValue: [JSONValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var objectValue: [String: JSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }
}

public struct GateRequest: Codable, Sendable {
    public let id: JSONValue?
    public let op: String
    public let token: String?
    public let params: [String: JSONValue]?

    public init(id: JSONValue? = nil, op: String, token: String? = nil, params: [String: JSONValue]? = nil) {
        self.id = id
        self.op = op
        self.token = token
        self.params = params
    }
}

public struct GateErrorPayload: Codable, Sendable {
    public let code: String
    public let message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public struct GateResponseEnvelope: Codable, Sendable {
    public let id: JSONValue?
    public let ok: Bool
    public let result: JSONValue?
    public let error: GateErrorPayload?
    public let binaryLen: Int
    public let hasFD: Bool

    public init(
        id: JSONValue? = nil,
        ok: Bool,
        result: JSONValue? = nil,
        error: GateErrorPayload? = nil,
        binaryLen: Int = 0,
        hasFD: Bool = false
    ) {
        self.id = id
        self.ok = ok
        self.result = result
        self.error = error
        self.binaryLen = binaryLen
        self.hasFD = hasFD
    }

    enum CodingKeys: String, CodingKey {
        case id, ok, result, error
        case binaryLen = "binary_len"
        case hasFD = "has_fd"
    }
}

public struct GateError: Error, Sendable {
    public let code: String
    public let message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public struct StreamAttachment: Sendable {
    public let streamID: String
    public let stop: @Sendable () -> Void

    public init(streamID: String, stop: @escaping @Sendable () -> Void) {
        self.streamID = streamID
        self.stop = stop
    }
}

/// Result returned by a request handler to SocketServer.
/// Note: if `fdToTransfer` is set, SocketServer sends it via SCM_RIGHTS and closes it if `closeFDAfterSend` is true.
public struct RouteResult: Sendable {
    public let result: JSONValue
    public let binaryPayload: Data?
    public let fdToTransfer: Int32?
    public let closeFDAfterSend: Bool
    public let stream: StreamAttachment?

    public init(
        result: JSONValue,
        binaryPayload: Data? = nil,
        fdToTransfer: Int32? = nil,
        closeFDAfterSend: Bool = true,
        stream: StreamAttachment? = nil
    ) {
        self.result = result
        self.binaryPayload = binaryPayload
        self.fdToTransfer = fdToTransfer
        self.closeFDAfterSend = closeFDAfterSend
        self.stream = stream
    }
}

public struct StreamEventWriter: Sendable {
    private let _sendLine: @Sendable (Data) -> Bool
    private let _abortHandler: (@Sendable (Data?) -> Void)?

    public init(
        sendLine: @escaping @Sendable (Data) -> Bool,
        abortHandler: (@Sendable (Data?) -> Void)? = nil
    ) {
        self._sendLine = sendLine
        self._abortHandler = abortHandler
    }

    @discardableResult
    public func sendJSONEvent(_ payload: [String: JSONValue]) -> Bool {
        guard var data = try? JSONEncoder().encode(JSONValue.object(payload)) else {
            return false
        }
        data.append(0x0A)
        return _sendLine(data)
    }

    /// Emits an optional terminal JSON event (best-effort) and tears down the stream connection.
    public func abort(withEvent payload: [String: JSONValue]?) {
        let encoded: Data?
        if let payload, var data = try? JSONEncoder().encode(JSONValue.object(payload)) {
            data.append(0x0A)
            encoded = data
        } else {
            encoded = nil
        }
        if let _abortHandler {
            _abortHandler(encoded)
        } else if let encoded {
            _ = _sendLine(encoded)
        }
    }
}

public enum ShmRingConstants {
    public static let magic: [UInt8] = Array("MGRING01".utf8)
    public static let version: UInt32 = 1
    public static let headerBytes: Int = 4096
    public static let slotMetaOffset: Int = 64
    public static let slotMetaStride: Int = 64
    public static let pixelFormatBGRA: UInt32 = 0x42475241 // 'BGRA'
}

public struct RingFrameTick: Sendable {
    public let seq: UInt64
    public let slot: Int
    public let width: Int
    public let height: Int
    public let bytesPerRow: Int
    public let byteLen: Int
    public let tsNs: UInt64
    public let captureToReadyUs: UInt32

    public init(
        seq: UInt64,
        slot: Int,
        width: Int,
        height: Int,
        bytesPerRow: Int,
        byteLen: Int,
        tsNs: UInt64,
        captureToReadyUs: UInt32
    ) {
        self.seq = seq
        self.slot = slot
        self.width = width
        self.height = height
        self.bytesPerRow = bytesPerRow
        self.byteLen = byteLen
        self.tsNs = tsNs
        self.captureToReadyUs = captureToReadyUs
    }
}

public enum MonotonicClock {
    public static func uptimeNanoseconds() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds
    }
}
