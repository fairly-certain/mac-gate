import Foundation
import LocalAuthentication

public final class ApprovalGate: @unchecked Sendable {
    private final class ContextBox: @unchecked Sendable {
        let context: LAContext

        init(_ context: LAContext) {
            self.context = context
        }
    }

    private final class TimeoutTimer: @unchecked Sendable {
        private let lock = NSLock()
        private var timer: DispatchSourceTimer?

        init(queue: DispatchQueue, timeoutSeconds: Double, onTimeout: @escaping @Sendable () -> Void) {
            let source = DispatchSource.makeTimerSource(queue: queue)
            source.schedule(deadline: .now() + timeoutSeconds)
            source.setEventHandler { [weak self] in
                self?.cancel()
                onTimeout()
            }
            self.timer = source
            source.resume()
        }

        func cancel() {
            let source = lock.withLock { () -> DispatchSourceTimer? in
                let current = timer
                timer = nil
                return current
            }
            source?.cancel()
        }
    }

    private final class OnceContinuation: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Void, Error>?

        init(_ continuation: CheckedContinuation<Void, Error>) {
            self.continuation = continuation
        }

        @discardableResult
        func resume(returning: Void = ()) -> Bool {
            let cont = take()
            cont?.resume(returning: returning)
            return cont != nil
        }

        @discardableResult
        func resume(throwing error: Error) -> Bool {
            let cont = take()
            cont?.resume(throwing: error)
            return cont != nil
        }

        private func take() -> CheckedContinuation<Void, Error>? {
            lock.withLock {
                let current = continuation
                continuation = nil
                return current
            }
        }
    }

    private let queueLock = NSLock()
    private var isPrompting = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private let timeoutQueue = DispatchQueue(label: "com.macgate.approval.timeout", qos: .userInitiated)

    public init() {}

    public func requestApproval(
        callerLabel: String,
        op: String,
        targetSummary: String?,
        timeoutSeconds: Double = 30.0
    ) async throws {
        await acquireTurn()
        defer { releaseTurn() }

        let effectiveTimeout = (timeoutSeconds.isFinite && timeoutSeconds > 0)
            ? timeoutSeconds
            : 30.0

        let trimmedTarget = targetSummary?.trimmingCharacters(in: .whitespacesAndNewlines)
        let reason: String
        if let target = trimmedTarget, !target.isEmpty {
            reason = "MacGate: allow '\(callerLabel)' to run '\(op)' (\(target))"
        } else {
            reason = "MacGate: allow '\(callerLabel)' to run '\(op)'"
        }

        let contextBox = ContextBox(LAContext())
        var authError: NSError?
        guard contextBox.context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            let message = authError?.localizedDescription ?? "Device owner authentication is unavailable"
            throw GateError(code: "approval_denied", message: message)
        }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let once = OnceContinuation(continuation)

            let timeoutTimer = TimeoutTimer(queue: timeoutQueue, timeoutSeconds: effectiveTimeout) {
                if once.resume(
                    throwing: GateError(
                        code: "approval_denied",
                        message: "Approval timed out after \(Int(effectiveTimeout.rounded()))s"
                    )
                ) {
                    contextBox.context.invalidate()
                }
            }

            contextBox.context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                timeoutTimer.cancel()
                if success {
                    once.resume()
                } else {
                    let message = error?.localizedDescription ?? "Approval denied"
                    once.resume(throwing: GateError(code: "approval_denied", message: message))
                }
            }
        }
    }

    private func acquireTurn() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let granted = queueLock.withLock { () -> Bool in
                if !isPrompting {
                    isPrompting = true
                    return true
                }
                waiters.append(continuation)
                return false
            }
            if granted {
                continuation.resume()
            }
        }
    }

    private func releaseTurn() {
        let next = queueLock.withLock { () -> CheckedContinuation<Void, Never>? in
            if !waiters.isEmpty {
                return waiters.removeFirst()
            }
            isPrompting = false
            return nil
        }
        next?.resume()
    }
}
