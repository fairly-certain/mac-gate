import AppKit
import ApplicationServices
import Foundation

public final class AutomationProvider: @unchecked Sendable {
    private static let minTimeoutSeconds = 1.0
    private static let maxTimeoutSeconds = 60.0
    private let executionQueue = DispatchQueue(label: "com.macgate.automation", qos: .userInitiated)

    public init() {}

    public func runAppleScript(
        script: String,
        targetApp: String?,
        timeoutSeconds: Double
    ) async throws -> JSONValue {
        guard !script.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw GateError(code: "invalid_params", message: "script must not be empty")
        }
        guard timeoutSeconds.isFinite else {
            throw GateError(code: "invalid_params", message: "timeout_s must be a finite number")
        }

        let clampedTimeout = max(Self.minTimeoutSeconds, min(Self.maxTimeoutSeconds, timeoutSeconds))
        let deadline = Date().addingTimeInterval(clampedTimeout)
        let trimmedTarget = targetApp?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTarget = (trimmedTarget?.isEmpty == false) ? trimmedTarget : nil

        let targetBundleID = cleanTarget.flatMap { Self.resolveBundleIdentifier(for: $0) }

        return try await withCheckedThrowingContinuation { continuation in
            let gate = OnceContinuation(continuation)

            let timeoutWork = DispatchWorkItem {
                gate.resume(
                    throwing: GateError(
                        code: "timeout",
                        message: "AppleScript execution timed out after \(clampedTimeout)s"
                    )
                )
            }
            gate.setTimeout(timeoutWork)
            DispatchQueue.global(qos: .userInitiated).asyncAfter(
                deadline: .now() + clampedTimeout,
                execute: timeoutWork
            )

            executionQueue.async {
                if gate.isSettled || Date() >= deadline {
                    gate.resume(
                        throwing: GateError(
                            code: "timeout",
                            message: "AppleScript execution timed out after \(clampedTimeout)s"
                        )
                    )
                    return
                }

                if let cleanTarget, let targetBundleID {
                    let descriptor = NSAppleEventDescriptor(bundleIdentifier: targetBundleID)
                    if let aeDesc = descriptor.aeDesc {
                        let status = AEDeterminePermissionToAutomateTarget(
                            aeDesc,
                            typeWildCard,
                            typeWildCard,
                            true
                        )
                        if status == OSStatus(errAEEventNotPermitted) {
                            gate.resume(
                                throwing: GateError(
                                    code: "permission_denied",
                                    message: "Automation permission denied for \(cleanTarget)"
                                )
                            )
                            return
                        }
                    }
                }

                guard let appleScript = NSAppleScript(source: script) else {
                    gate.resume(
                        throwing: GateError(
                            code: "automation_error",
                            message: "Failed to initialize NSAppleScript"
                        )
                    )
                    return
                }

                if gate.isSettled || Date() >= deadline {
                    gate.resume(
                        throwing: GateError(
                            code: "timeout",
                            message: "AppleScript execution timed out after \(clampedTimeout)s"
                        )
                    )
                    return
                }

                let startNs = MonotonicClock.uptimeNanoseconds()
                var errorDict: NSDictionary?
                let resultDescriptor = appleScript.executeAndReturnError(&errorDict)
                let durationMs = Double(MonotonicClock.uptimeNanoseconds() - startNs) / 1_000_000.0

                if let errorDict {
                    let errorNumber = (errorDict[NSAppleScript.errorNumber] as? NSNumber)?.intValue
                    let errorMessage = (errorDict[NSAppleScript.errorMessage] as? String)
                        ?? "AppleScript execution failed"

                    if errorNumber == Int(errAEEventNotPermitted) {
                        gate.resume(
                            throwing: GateError(
                                code: "permission_denied",
                                message: errorMessage
                            )
                        )
                        return
                    }

                    let suffix = errorNumber.map { " (error \($0))" } ?? ""
                    gate.resume(
                        throwing: GateError(
                            code: "automation_error",
                            message: "\(errorMessage)\(suffix)"
                        )
                    )
                    return
                }

                let output = resultDescriptor.stringValue ?? ""
                gate.resume(
                    returning: .object([
                        "output": .string(output),
                        "target_app": cleanTarget.map(JSONValue.string) ?? .null,
                        "duration_ms": .double(durationMs)
                    ])
                )
            }
        }
    }

    // MARK: - Helpers

    private static func resolveBundleIdentifier(for targetApp: String) -> String? {
        if targetApp.contains(".") && !targetApp.contains("/") {
            return targetApp
        }

        let lowered = targetApp.lowercased()
        let runningApps = NSWorkspace.shared.runningApplications
        if let match = runningApps.first(where: {
            $0.localizedName?.lowercased() == lowered
        }) {
            return match.bundleIdentifier
        }

        let candidatePaths = [
            "/Applications/\(targetApp).app",
            "/System/Applications/\(targetApp).app",
            "/System/Applications/Utilities/\(targetApp).app"
        ]
        for path in candidatePaths {
            if let bundleID = Bundle(path: path)?.bundleIdentifier {
                return bundleID
            }
        }

        return nil
    }
}

private final class OnceContinuation<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var timeoutWork: DispatchWorkItem?

    init(_ continuation: CheckedContinuation<T, Error>) {
        self.continuation = continuation
    }

    var isSettled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return continuation == nil
    }

    func setTimeout(_ workItem: DispatchWorkItem) {
        lock.lock()
        if continuation != nil {
            timeoutWork = workItem
        } else {
            workItem.cancel()
        }
        lock.unlock()
    }

    func resume(returning value: T) {
        lock.lock()
        guard let cont = continuation else {
            lock.unlock()
            return
        }
        continuation = nil
        let work = timeoutWork
        timeoutWork = nil
        lock.unlock()
        work?.cancel()
        cont.resume(returning: value)
    }

    func resume(throwing error: Error) {
        lock.lock()
        guard let cont = continuation else {
            lock.unlock()
            return
        }
        continuation = nil
        let work = timeoutWork
        timeoutWork = nil
        lock.unlock()
        work?.cancel()
        cont.resume(throwing: error)
    }
}
