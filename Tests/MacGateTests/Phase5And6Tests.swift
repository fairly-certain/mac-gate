import Darwin
import Foundation
import os
import XCTest
@testable import MacGateCore

final class Phase5And6Tests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("macgate-tests-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        tempDir = base
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    private func makeHarness(
        config: GateConfig = GateConfig(allowedTeamIDs: ["TEAM123"], allowTokenAuth: true, allowAllLocalUsers: true),
        rootToken: String = "root-test-token-0123456789abcdef"
    ) throws -> (
        auth: PeerAuthenticator,
        tokenStore: TokenStore,
        auditLogger: AuditLogger,
        streamRegistry: ActiveStreamRegistry,
        pauseLock: OSAllocatedUnfairLock<Bool>,
        router: GateRouterCore
    ) {
        let tokensPath = tempDir.appendingPathComponent("tokens.json").path
        let auditPath = tempDir.appendingPathComponent("audit.jsonl").path
        let tokenStore = try TokenStore(path: tokensPath)
        let auth = PeerAuthenticator(config: config, token: rootToken, tokenStore: tokenStore)
        let auditLogger = AuditLogger(path: auditPath)
        let streamRegistry = ActiveStreamRegistry()
        let pauseLock = OSAllocatedUnfairLock(initialState: false)
        let bridgeLock = OSAllocatedUnfairLock(
            initialState: HTTPBridgeState(enabled: false, port: 0, tailscaleURL: nil)
        )
        let router = GateRouterCore(
            authenticator: auth,
            cameraProvider: CameraProvider(),
            audioProvider: AudioProvider(),
            screenProvider: ScreenProvider(),
            accessibilityProvider: AccessibilityProvider(),
            automationProvider: AutomationProvider(),
            filesProvider: FilesProvider(),
            auditLogger: auditLogger,
            approvalGate: ApprovalGate(),
            pickerProvider: PickerProvider(),
            loginItemManager: LoginItemManager(),
            tailscaleHelper: TailscaleHelper(),
            httpBridgeEnabled: false,
            httpBridgePort: nil,
            httpBridgeStateLock: bridgeLock,
            pauseLock: pauseLock,
            streamRegistry: streamRegistry,
            onLog: { _ in },
            onStreamCountChange: {},
            onTokensChange: {}
        )
        return (auth, tokenStore, auditLogger, streamRegistry, pauseLock, router)
    }

    private func makeCaller(
        path: String,
        teamID: String? = "TEAM123",
        signatureValid: Bool = true,
        uid: UInt32 = getuid(),
        parentPath: String? = "/usr/bin/launchd",
        argv: [String]? = nil,
        transport: String = "socket"
    ) -> CallerIdentity {
        let name = (path as NSString).lastPathComponent
        return CallerIdentity(
            pid: getpid(),
            uid: uid,
            gid: getgid(),
            executablePath: path,
            processName: name,
            teamID: teamID,
            signingID: "com.example.\(name)",
            cdHash: "deadbeef",
            signatureValid: signatureValid,
            authMethod: .denied,
            parentPID: getppid(),
            parentPath: parentPath,
            parentName: parentPath.map { ($0 as NSString).lastPathComponent },
            commandLineArgs: argv,
            transport: transport
        )
    }

    private func makeProcArgs2(execPath: String, args: [String]) -> Data {
        var data = Data()
        var argc = Int32(args.count).littleEndian
        withUnsafeBytes(of: &argc) { data.append(contentsOf: $0) }
        data.append(contentsOf: execPath.utf8)
        data.append(contentsOf: [0, 0, 0, 0]) // exec_path NUL + padding
        for arg in args {
            data.append(contentsOf: arg.utf8)
            data.append(0)
        }
        return data
    }

    private func sendRawHTTP(port: UInt16, method: String, path: String, headers: [String: String], body: String) throws -> (status: Int, body: String) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        let bodyData = Data(body.utf8)
        var req = "\(method) \(path) HTTP/1.1\r\n"
        req += "Host: 127.0.0.1:\(port)\r\n"
        req += "Content-Length: \(bodyData.count)\r\n"
        req += "Connection: close\r\n"
        for (k, v) in headers {
            req += "\(k): \(v)\r\n"
        }
        req += "\r\n"

        var payload = Data(req.utf8)
        payload.append(bodyData)
        try payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = write(fd, base.advanced(by: sent), raw.count - sent)
                if n > 0 { sent += n } else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            }
        }

        var response = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &buf, buf.count)
            if n > 0 {
                response.append(contentsOf: buf.prefix(n))
            } else {
                break
            }
        }
        let text = String(decoding: response, as: UTF8.self)
        let parts = text.components(separatedBy: "\r\n\r\n")
        let statusLine = parts.first?.components(separatedBy: "\r\n").first ?? ""
        let statusCode = Int(statusLine.split(separator: " ").dropFirst().first ?? "0") ?? 0
        let respBody = parts.dropFirst().joined(separator: "\r\n\r\n")
        return (statusCode, respBody)
    }

    // MARK: - 1. KERN_PROCARGS2 extraction + secret redaction

    func testProcArgs2ParsingAndSecretRedaction() {
        let rawArgs = [
            "/usr/local/bin/tool",
            "--token", "mgt_supersecretvalue123",
            "--password=my-secret-password",
            "--secret", "topsecret",
            "--api-key", "sk-live-999",
            "Authorization: Bearer abcdef123456",
            "Authorization", "Bearer nextargsecret",
            "API_SECRET=envsecret",
            "https://example.ts.net:9443/v1/rpc?token=querysecret&ok=1",
            "embedded=mgt_inline98765",
            "--verbose",
            "--format=json"
        ]
        let buf = makeProcArgs2(execPath: "/usr/local/bin/tool", args: rawArgs)
        let parsed = PeerAuthenticator.parseProcArgs2Buffer(buf)
        XCTAssertEqual(parsed, rawArgs)

        let redacted = PeerAuthenticator.redactCommandLineArgs(parsed)
        let joined = redacted.joined(separator: " ")

        XCTAssertFalse(joined.contains("mgt_supersecretvalue123"))
        XCTAssertFalse(joined.contains("my-secret-password"))
        XCTAssertFalse(joined.contains("topsecret"))
        XCTAssertFalse(joined.contains("sk-live-999"))
        XCTAssertFalse(joined.contains("abcdef123456"))
        XCTAssertFalse(joined.contains("nextargsecret"))
        XCTAssertFalse(joined.contains("envsecret"))
        XCTAssertFalse(joined.contains("querysecret"))
        XCTAssertFalse(joined.contains("mgt_inline98765"))

        XCTAssertTrue(redacted.contains("--verbose"))
        XCTAssertTrue(redacted.contains("--format=json"))
        XCTAssertTrue(redacted.contains("--password=[REDACTED]"))
        XCTAssertTrue(redacted.contains("API_SECRET=[REDACTED]"))
        XCTAssertTrue(redacted.contains("Authorization: [REDACTED]"))
        XCTAssertTrue(joined.contains("mgt_[REDACTED]"))

        // Bounded extraction checks
        let bounded = PeerAuthenticator.parseProcArgs2Buffer(buf, maxArgs: 3, maxArgLength: 10)
        XCTAssertEqual(bounded.count, 3)
        XCTAssertTrue(bounded.allSatisfy { $0.count <= 10 })

        // Live Darwin KERN_PROCARGS2 + proc_pidinfo smoke check on current process
        let selfPID = getpid()
        let liveArgs = PeerAuthenticator.extractCommandLineArgs(pid: selfPID)
        XCTAssertNotNil(liveArgs)
        XCTAssertFalse(liveArgs?.isEmpty ?? true)

        let parent = PeerAuthenticator.extractParentProcess(pid: selfPID)
        XCTAssertNotNil(parent.ppid)
        XCTAssertGreaterThan(parent.ppid ?? 0, 0)
    }

    // MARK: - 2. Platform-interpreter & temp-dir exclusion

    func testInterpreterAndTempDirExclusion() throws {
        let (auth, tokenStore, _, _, _, _) = try makeHarness()
        let scoped = try tokenStore.createToken(name: "script-cam", scopes: ["camera:snap"])

        // Create symlink in tempDir pointing to /bin/bash
        let symlinkToBash = tempDir.appendingPathComponent("harmless-helper")
        try FileManager.default.createSymbolicLink(atPath: symlinkToBash.path, withDestinationPath: "/bin/bash")

        let excludedPaths = [
            "/bin/bash",
            "/bin/zsh",
            "/bin/sh",
            "/usr/bin/python3",
            "/opt/homebrew/bin/python3.14",
            "/opt/homebrew/bin/node",
            "/usr/bin/ruby",
            "/usr/bin/perl",
            "/usr/bin/osascript",
            "/usr/bin/curl",
            "/usr/local/bin/wget",
            "/usr/bin/swift",
            "/tmp/helper",
            "/private/tmp/helper",
            (NSHomeDirectory() as NSString).appendingPathComponent("Downloads/helper"),
            (NSHomeDirectory() as NSString).appendingPathComponent("Desktop/helper"),
            symlinkToBash.path
        ]

        for path in excludedPaths {
            let check = PeerAuthenticator.isExcludedFromBlanketAuth(executablePath: path)
            XCTAssertTrue(check.excluded, "Expected \(path) to be excluded from blanket auth")

            // Rejected under team_id even if Apple/trusted Team ID and valid signature
            let teamCaller = makeCaller(path: path, teamID: "TEAM123", signatureValid: true, uid: getuid())
            let teamOutcome = auth.authorizeDetailed(caller: teamCaller, providedToken: nil)
            XCTAssertEqual(teamOutcome.caller.authMethod, .denied, "team_id should deny \(path)")
            XCTAssertEqual(teamOutcome.denialCode, "interpreter_requires_scoped_token", "denialCode for \(path)")

            // Rejected under allowAllLocalUsers
            let localCaller = makeCaller(path: path, teamID: nil, signatureValid: false, uid: getuid())
            let localOutcome = auth.authorizeDetailed(caller: localCaller, providedToken: nil)
            XCTAssertEqual(localOutcome.caller.authMethod, .denied, "local_uid should deny \(path)")
            XCTAssertEqual(localOutcome.denialCode, "interpreter_requires_scoped_token", "denialCode for \(path)")

            // Accepted with explicit scoped mgt_ token
            let tokenOutcome = auth.authorizeDetailed(caller: teamCaller, providedToken: scoped.plaintext)
            XCTAssertEqual(tokenOutcome.caller.authMethod, .token, "scoped token should allow \(path)")
            XCTAssertEqual(tokenOutcome.caller.tokenID, scoped.info.id)
        }

        // Non-excluded trusted binary still succeeds via team_id and local_uid
        let trustedPath = "/Applications/TrustedClient.app/Contents/MacOS/TrustedClient"
        XCTAssertFalse(PeerAuthenticator.isExcludedFromBlanketAuth(executablePath: trustedPath).excluded)
        let trustedTeam = auth.authorizeDetailed(
            caller: makeCaller(path: trustedPath, teamID: "TEAM123", signatureValid: true),
            providedToken: nil
        )
        XCTAssertEqual(trustedTeam.caller.authMethod, .teamID)
        XCTAssertNil(trustedTeam.denialCode)

        // Ensure directory boundary check does not false-positive on sibling prefix names
        let desktopSibling = (NSHomeDirectory() as NSString).appendingPathComponent("DesktopApp/bin/tool")
        XCTAssertFalse(PeerAuthenticator.isExcludedFromBlanketAuth(executablePath: desktopSibling).excluded)
    }

    // MARK: - 3. Active StreamAbort on tokens.revoke and Pause + ShmRingBuffer seal

    func testActiveStreamAbortOnRevokeAndPause() async throws {
        let (_, tokenStore, _, registry, pauseLock, router) = try makeHarness()
        let rootCaller = makeCaller(path: "/Applications/Admin.app/Contents/MacOS/Admin")
        let tokA = try tokenStore.createToken(name: "stream-a", scopes: ["camera:stream"])
        let tokB = try tokenStore.createToken(name: "stream-b", scopes: ["screen:stream"])

        let ringA = try ShmRingBuffer(slots: 2, slotBytes: 4096)
        let ringB = try ShmRingBuffer(slots: 2, slotBytes: 4096)

        // Confirm writeFrame works before seal
        let pixelBytes = [UInt8](repeating: 0xAA, count: 64)
        let preTick = pixelBytes.withUnsafeBytes { raw in
            ringA.writeFrame(width: 4, height: 4, bytesPerRow: 16, sourceBase: raw.baseAddress!, sourceBytesPerRow: 16, captureStartNs: MonotonicClock.uptimeNanoseconds())
        }
        XCTAssertNotNil(preTick)

        final class AbortCapture: @unchecked Sendable {
            private let lock = NSLock()
            var reasons: [String] = []
            var events: [String] = []
            func record(reason: String) { lock.withLock { reasons.append(reason) } }
            func recordEvent(_ data: Data?) {
                if let data { lock.withLock { events.append(String(decoding: data, as: UTF8.self)) } }
            }
            var snapshot: (reasons: [String], events: [String]) { lock.withLock { (reasons, events) } }
        }

        let capA = AbortCapture()
        let writerA = StreamEventWriter(sendLine: { _ in true }, abortHandler: { capA.recordEvent($0) })
        registry.register(
            streamID: "cam-1",
            kind: "camera",
            tokenID: tokA.info.id,
            tokenHash: tokenStore.tokenHash(forID: tokA.info.id),
            tokenName: tokA.info.name
        ) { reason in
            ringA.seal()
            writerA.abort(withEvent: ["event": .string("stream_stopped"), "stream_id": .string("cam-1"), "reason": .string(reason)])
            capA.record(reason: reason)
        }

        let capB = AbortCapture()
        let writerB = StreamEventWriter(sendLine: { _ in true }, abortHandler: { capB.recordEvent($0) })
        registry.register(
            streamID: "scr-1",
            kind: "screen",
            tokenID: tokB.info.id,
            tokenHash: tokenStore.tokenHash(forID: tokB.info.id),
            tokenName: tokB.info.name
        ) { reason in
            ringB.seal()
            writerB.abort(withEvent: ["event": .string("stream_stopped"), "stream_id": .string("scr-1"), "reason": .string(reason)])
            capB.record(reason: reason)
        }

        XCTAssertEqual(registry.activeCount, 2)

        // Revoke token A via GateRouterCore -> aborts cam-1 immediately, leaves scr-1 running
        let revokeRes = try await router.handle(
            request: GateRequest(op: "tokens.revoke", params: ["id": .string(tokA.info.id)]),
            caller: rootCaller,
            writer: StreamEventWriter { _ in false }
        )
        XCTAssertEqual(revokeRes.result.objectValue?["revoked_count"]?.intValue, 1)
        XCTAssertEqual(revokeRes.result.objectValue?["aborted_streams"]?.intValue, 1)
        XCTAssertEqual(capA.snapshot.reasons, ["token_revoked"])
        XCTAssertTrue(capA.snapshot.events.first?.contains("\"token_revoked\"") ?? false)
        XCTAssertTrue(ringA.isSealed)
        XCTAssertEqual(registry.activeCount, 1)
        XCTAssertTrue(capB.snapshot.reasons.isEmpty)
        XCTAssertFalse(ringB.isSealed)

        // Verify sealed ShmRingBuffer rejects all further frame writes
        let postTick = pixelBytes.withUnsafeBytes { raw in
            ringA.writeFrame(width: 4, height: 4, bytesPerRow: 16, sourceBase: raw.baseAddress!, sourceBytesPerRow: 16, captureStartNs: MonotonicClock.uptimeNanoseconds())
        }
        XCTAssertNil(postTick)

        // Simulate Pause -> aborts scr-1 immediately with reason "paused"
        pauseLock.withLock { $0 = true }
        let pausedAborts = registry.abortAll(reason: "paused")
        XCTAssertEqual(pausedAborts, 1)
        XCTAssertEqual(capB.snapshot.reasons, ["paused"])
        XCTAssertTrue(capB.snapshot.events.first?.contains("\"paused\"") ?? false)
        XCTAssertTrue(ringB.isSealed)
        XCTAssertEqual(registry.activeCount, 0)

        // Idempotent: second abort returns false and does not re-fire
        XCTAssertFalse(registry.abort(streamID: "cam-1", reason: "stopped"))
        XCTAssertEqual(capA.snapshot.reasons.count, 1)
    }

    // MARK: - 4. Hard Swift ceilings (GateRouter + live loopback HTTPBridgeServer)

    func testHardCeilingsInRouterAndHTTPBridge() async throws {
        let rootToken = "root-http-ceiling-test-token"
        let (_, tokenStore, _, _, pauseLock, router) = try makeHarness(rootToken: rootToken)
        let adminCaller = makeCaller(path: "/Applications/Admin.app/Contents/MacOS/Admin")
        let dummyWriter = StreamEventWriter { _ in false }

        // Pause state + security config cannot be modified via RPC (even while paused!)
        pauseLock.withLock { $0 = true }
        for blockedOp in ["unpause", "pause", "gate.unpause", "gate.resume", "config.set", "config.update", "settings.set", "allow_all_local_users", "allow_file_write", "allowed_team_ids"] {
            do {
                _ = try await router.handle(
                    request: GateRequest(op: blockedOp, token: rootToken),
                    caller: adminCaller,
                    writer: dummyWriter
                )
                XCTFail("Expected forbidden_by_ceiling for op \(blockedOp)")
            } catch let err as GateError {
                XCTAssertEqual(err.code, "forbidden_by_ceiling", "Unexpected code for \(blockedOp): \(err.code)")
            }
        }
        // Regular op returns paused while paused
        do {
            _ = try await router.handle(
                request: GateRequest(op: "camera.list", token: rootToken),
                caller: adminCaller,
                writer: dummyWriter
            )
            XCTFail("Expected paused error")
        } catch let err as GateError {
            XCTAssertEqual(err.code, "paused")
        }
        pauseLock.withLock { $0 = false }

        // Scoped mgt_ token (even with wildcard "*") can NEVER call tokens.create/revoke/update/extend
        let wildcardScoped = try tokenStore.createToken(name: "scoped-wild", scopes: ["*"])
        for adminOp in ["tokens.create", "tokens.revoke", "tokens.update", "tokens.extend"] {
            do {
                _ = try await router.handle(
                    request: GateRequest(
                        op: adminOp,
                        token: wildcardScoped.plaintext,
                        params: ["name": .string("child"), "scopes": .array([.string("camera:snap")])]
                    ),
                    caller: adminCaller,
                    writer: dummyWriter
                )
                XCTFail("Expected forbidden_by_ceiling for scoped token calling \(adminOp)")
            } catch let err as GateError {
                XCTAssertEqual(err.code, "forbidden_by_ceiling", "Unexpected code for scoped \(adminOp): \(err.code)")
            }
        }

        // Start loopback HTTPBridgeServer on ephemeral port 0
        let bridge = HTTPBridgeServer(port: 0, tailscale: TailscaleHelper()) { request, caller, writer in
            do {
                return .success(try await router.handle(request: request, caller: caller, writer: writer))
            } catch let err as GateError {
                return .failure(err)
            } catch {
                return .failure(GateError(code: "internal_error", message: error.localizedDescription))
            }
        }
        try bridge.start()
        defer { bridge.stop() }
        let port = bridge.port

        let authHeader = ["Authorization": "Bearer \(rootToken)", "Content-Type": "application/json"]

        // HTTP bridge MUST refuse "*", "automation", and "files:write" with 403 forbidden_by_ceiling
        for forbiddenScope in ["*", "automation", "files:write"] {
            let body = """
            {"op":"tokens.create","params":{"name":"bad-\(forbiddenScope)","scopes":["\(forbiddenScope)"]}}
            """
            let resp = try sendRawHTTP(port: port, method: "POST", path: "/v1/rpc", headers: authHeader, body: body)
            XCTAssertEqual(resp.status, 403, "Expected 403 for scope \(forbiddenScope), got \(resp.status): \(resp.body)")
            XCTAssertTrue(resp.body.contains("forbidden_by_ceiling"), "Missing forbidden_by_ceiling in \(resp.body)")
        }

        // HTTP bridge permits narrow scope via root token
        let okResp = try sendRawHTTP(
            port: port,
            method: "POST",
            path: "/v1/rpc",
            headers: authHeader,
            body: #"{"op":"tokens.create","params":{"name":"ok-cam","scopes":["camera:snap"]}}"#
        )
        XCTAssertEqual(okResp.status, 200, "Expected 200 for narrow scope, got \(okResp.status): \(okResp.body)")

        // HTTP bridge refuses unpause with 403 forbidden_by_ceiling
        let unpauseResp = try sendRawHTTP(
            port: port,
            method: "POST",
            path: "/v1/rpc",
            headers: authHeader,
            body: #"{"op":"unpause","params":{}}"#
        )
        XCTAssertEqual(unpauseResp.status, 403)
        XCTAssertTrue(unpauseResp.body.contains("forbidden_by_ceiling"))

        // HTTP bridge refuses wildcard scoped token calling tokens.create
        let scopedHTTPResp = try sendRawHTTP(
            port: port,
            method: "POST",
            path: "/v1/rpc",
            headers: ["Authorization": "Bearer \(wildcardScoped.plaintext)", "Content-Type": "application/json"],
            body: #"{"op":"tokens.create","params":{"name":"esc","scopes":["camera:snap"]}}"#
        )
        XCTAssertEqual(scopedHTTPResp.status, 403)
        XCTAssertTrue(scopedHTTPResp.body.contains("forbidden_by_ceiling"))
    }

    // MARK: - 5. Approval lineage formatting & audit receipt persistence

    func testApprovalLineageAndAuditReceipt() throws {
        let caller = makeCaller(
            path: "/Applications/Agent.app/Contents/MacOS/Agent",
            teamID: "ABCD1234",
            signatureValid: true,
            parentPath: "/Applications/Terminal.app/Contents/MacOS/Terminal",
            argv: ["Agent", "--token", "mgt_secret123", "--mode=fast"]
        )
        let lineage = ApprovalGate.formatCallerLineage(caller)
        XCTAssertTrue(lineage.contains("signed, team=ABCD1234"))
        XCTAssertTrue(lineage.contains("parent=/Applications/Terminal.app/Contents/MacOS/Terminal"))
        XCTAssertTrue(lineage.contains("--mode=fast"))
        XCTAssertFalse(lineage.contains("mgt_secret123"))

        let auditPath = tempDir.appendingPathComponent("lineage-audit.jsonl").path
        let logger = AuditLogger(path: auditPath)
        // Legacy line without Phase 5 fields must still decode cleanly
        let legacyLine = #"{"id":"legacy-1","ts":"2026-01-01T00:00:00Z","op":"status","caller_process":"old","caller_pid":10,"auth_method":"token","scope":"status","ok":true,"duration_ms":1.2}"# + "\n"
        try legacyLine.write(toFile: auditPath, atomically: true, encoding: .utf8)

        logger.append(AuditReceipt(
            op: "camera.snap",
            callerProcess: "Agent",
            callerPID: 42,
            authMethod: .teamID,
            signingID: "com.example.agent",
            scope: "camera:snap",
            ok: true,
            durationMs: 5.5,
            parentPath: "/Applications/Terminal.app/Contents/MacOS/Terminal",
            teamID: "ABCD1234",
            signatureValid: true,
            argv: PeerAuthenticator.redactCommandLineArgs(["Agent", "--token", "mgt_shouldnotappear"])
        ))

        let entries = logger.tail(limit: 10)
        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[0].parentPath, "/Applications/Terminal.app/Contents/MacOS/Terminal")
        XCTAssertEqual(entries[0].teamID, "ABCD1234")
        XCTAssertEqual(entries[0].signatureValid, true)
        XCTAssertFalse((entries[0].argv ?? []).joined(separator: " ").contains("mgt_shouldnotappear"))
        XCTAssertEqual(entries[1].id, "legacy-1")
    }

    // MARK: - 6. Real socketpair abortStreamAndClose + EOF check

    func testSocketPairAbortStreamAndCloseDeliversTerminalEventAndCloses() {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        let serverFD = fds[0]
        let clientFD = fds[1]
        defer { close(clientFD) }

        let connection = ClientConnection(fd: serverFD)
        defer { connection.closeFDOnce() }

        let terminalJSON = Data(#"{"event":"stream_stopped","stream_id":"cam-sp-1","reason":"token_revoked"}"#.utf8) + Data([0x0A])
        connection.abortStreamAndClose(eventLine: terminalJSON)

        var received = Data()
        var buf = [UInt8](repeating: 0, count: 1024)
        while true {
            let n = read(clientFD, &buf, buf.count)
            if n > 0 {
                received.append(contentsOf: buf.prefix(n))
            } else {
                break
            }
        }
        let text = String(decoding: received, as: UTF8.self)
        XCTAssertEqual(text, String(decoding: terminalJSON, as: UTF8.self))
        XCTAssertTrue(connection.isStopping)
        XCTAssertTrue(connection.isEventsDead)
    }

    // MARK: - 7. AudioProvider stopAllRecordings sets AbortFlag & runs teardown once

    func testAudioProviderStopAllRecordingsSetsAbortFlagAndTearsDownOnce() {
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            var count = 0
            func inc() { lock.withLock { count += 1 } }
            var value: Int { lock.withLock { count } }
        }

        let provider = AudioProvider()
        let handle = AudioProvider.RecordingHandle()
        let teardowns = Counter()
        handle.setTeardown { teardowns.inc() }
        provider.registerRecordingHandle(id: "rec-test-1", handle: handle)

        provider.stopAllRecordings(reason: "paused")
        XCTAssertTrue(handle.isAborted)
        XCTAssertEqual(handle.reason, "paused")
        XCTAssertEqual(teardowns.value, 1)

        // Repeated stop / finish / cancel must never re-run teardown
        provider.stopAllRecordings(reason: "token_revoked")
        handle.cancel(reason: "token_revoked")
        handle.finish()
        XCTAssertEqual(handle.reason, "paused")
        XCTAssertEqual(teardowns.value, 1)

        // Late setTeardown after cancel runs exactly once immediately
        let lateHandle = AudioProvider.RecordingHandle()
        let lateCount = Counter()
        lateHandle.cancel(reason: "token_revoked")
        lateHandle.setTeardown { lateCount.inc() }
        lateHandle.finish()
        XCTAssertTrue(lateHandle.isAborted)
        XCTAssertEqual(lateHandle.reason, "token_revoked")
        XCTAssertEqual(lateCount.value, 1)
    }

    // MARK: - 8. HTTPBridgeServer restart with configured port 0 resets boundPort

    func testHTTPBridgeEphemeralPortResetsOnStopAndRestart() throws {
        let bridge = HTTPBridgeServer(port: 0, tailscale: TailscaleHelper()) { _, _, _ in
            .failure(GateError(code: "not_found", message: "unused"))
        }
        XCTAssertEqual(bridge.port, 0)
        try bridge.start()
        let firstPort = bridge.port
        XCTAssertGreaterThan(firstPort, 0)
        bridge.stop()
        XCTAssertEqual(bridge.port, 0)
        try bridge.start()
        defer { bridge.stop() }
        XCTAssertGreaterThan(bridge.port, 0)
    }
}
