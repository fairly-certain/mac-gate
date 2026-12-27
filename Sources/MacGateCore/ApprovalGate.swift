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
        private var settled = false
        private var pendingResult: Result<Void, Error>?

        init(_ continuation: CheckedContinuation<Void, Error>? = nil) {
            self.continuation = continuation
        }

        var isSettled: Bool {
            lock.withLock { settled }
        }

        func attach(_ cont: CheckedContinuation<Void, Error>) -> Bool {
            let immediate: Result<Void, Error>? = lock.withLock {
                if let pendingResult {
                    self.pendingResult = nil
                    return pendingResult
                }
                if settled {
                    return .failure(GateError(code: "approval_denied", message: "Approval request cancelled"))
                }
                continuation = cont
                return nil
            }
            if let immediate {
                cont.resume(with: immediate)
                return false
            }
            return true
        }

        @discardableResult
        func resume(returning: Void = ()) -> Bool {
            resume(with: .success(returning))
        }

        @discardableResult
        func resume(throwing error: Error) -> Bool {
            resume(with: .failure(error))
        }

        private func resume(with result: Result<Void, Error>) -> Bool {
            let (didWin, cont) = lock.withLock { () -> (Bool, CheckedContinuation<Void, Error>?) in
                if settled {
                    return (false, nil)
                }
                settled = true
                let current = continuation
                continuation = nil
                if current == nil {
                    pendingResult = result
                }
                return (true, current)
            }
            cont?.resume(with: result)
            return didWin
        }
    }

    private final class WaiterEntry: @unchecked Sendable {
        let id = UUID()
        let once = OnceContinuation()
        private let timerLock = NSLock()
        private var timer: TimeoutTimer?
        private var timerCancelled = false

        func setTimer(_ newTimer: TimeoutTimer) {
            let shouldCancel = timerLock.withLock { () -> Bool in
                if timerCancelled {
                    return true
                }
                timer = newTimer
                return false
            }
            if shouldCancel {
                newTimer.cancel()
            }
        }

        func cancelTimer() {
            let current = timerLock.withLock { () -> TimeoutTimer? in
                timerCancelled = true
                let t = timer
                timer = nil
                return t
            }
            current?.cancel()
        }
    }

    private let queueLock = NSLock()
    private var isPrompting = false
    private var waiters: [WaiterEntry] = []
    private let timeoutQueue = DispatchQueue(label: "com.macgate.approval.timeout", qos: .userInitiated)

    public init() {}

    public static func formatCallerLineage(_ caller: CallerIdentity) -> String {
        var parts: [String] = []
        if caller.signatureValid {
            if let team = caller.teamID, !team.isEmpty {
                parts.append("signed, team=\(team)")
            } else {
                parts.append("signed, ad-hoc")
            }
        } else {
            parts.append("unsigned")
        }
        if let parentPath = caller.parentPath, !parentPath.isEmpty {
            parts.append("parent=\(parentPath)")
        }
        if let rawArgs = caller.commandLineArgs, !rawArgs.isEmpty {
            let redacted = PeerAuthenticator.redactCommandLineArgs(rawArgs)
            let joined = redacted.joined(separator: " ")
            let clipped = joined.count > 160 ? String(joined.prefix(157)) + "..." : joined
            parts.append("argv=\(clipped)")
        }
        return parts.joined(separator: "; ")
    }

    public func requestApproval(
        callerLabel: String,
        op: String,
        targetSummary: String?,
        callerLineage: String? = nil,
        timeoutSeconds: Double = 30.0
    ) async throws {
        let effectiveTimeout = (timeoutSeconds.isFinite && timeoutSeconds > 0)
            ? timeoutSeconds
            : 30.0
        let deadline = Date().addingTimeInterval(effectiveTimeout)

        try await acquireTurn(deadline: deadline)
        defer { releaseTurn() }

        let remaining = deadline.timeIntervalSinceNow
        guard remaining > 0.05 else {
            throw GateError(code: "approval_denied", message: "Approval timed out")
        }

        let trimmedTarget = targetSummary?.trimmingCharacters(in: .whitespacesAndNewlines)
        var reason: String
        if let target = trimmedTarget, !target.isEmpty {
            reason = "MacGate: allow '\(callerLabel)' to run '\(op)' (\(target))"
        } else {
            reason = "MacGate: allow '\(callerLabel)' to run '\(op)'"
        }
        if let lineage = callerLineage?.trimmingCharacters(in: .whitespacesAndNewlines),
           !lineage.isEmpty {
            reason += " [\(lineage)]"
        }

        let contextBox = ContextBox(LAContext())
        var authError: NSError?
        guard contextBox.context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            let message = authError?.localizedDescription ?? "Device owner authentication is unavailable"
            throw GateError(code: "approval_denied", message: message)
        }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let once = OnceContinuation(continuation)

            let timeoutTimer = TimeoutTimer(queue: timeoutQueue, timeoutSeconds: remaining) {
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

    private func acquireTurn(deadline: Date) async throws {
        if Task.isCancelled {
            throw GateError(code: "approval_denied", message: "Approval request cancelled")
        }

        let waiter = WaiterEntry()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                guard waiter.once.attach(continuation) else {
                    return
                }

                enum EnqueueState {
                    case granted
                    case queued
                    case alreadySettled
                }

                let state = queueLock.withLock { () -> EnqueueState in
                    if waiter.once.isSettled {
                        return .alreadySettled
                    }
                    if !isPrompting {
                        isPrompting = true
                        return .granted
                    }
                    waiters.append(waiter)
                    return .queued
                }

                switch state {
                case .granted:
                    if !waiter.once.resume(returning: ()) {
                        // Cancelled in the narrow window after claiming isPrompting.
                        releaseTurn()
                    }
                case .alreadySettled:
                    return
                case .queued:
                    let waitTimeout = max(0.05, deadline.timeIntervalSinceNow)
                    let timer = TimeoutTimer(queue: timeoutQueue, timeoutSeconds: waitTimeout) { [weak self] in
                        self?.removeWaiter(id: waiter.id)
                        waiter.cancelTimer()
                        waiter.once.resume(
                            throwing: GateError(
                                code: "approval_denied",
                                message: "Approval timed out while waiting in queue"
                            )
                        )
                    }
                    waiter.setTimer(timer)
                }
            }
        } onCancel: { [weak self] in
            self?.removeWaiter(id: waiter.id)
            waiter.cancelTimer()
            waiter.once.resume(
                throwing: GateError(
                    code: "approval_denied",
                    message: "Approval request cancelled"
                )
            )
        }
    }

    private func removeWaiter(id: UUID) {
        queueLock.withLock {
            waiters.removeAll { $0.id == id }
        }
    }

    private func releaseTurn() {
        while true {
            let next = queueLock.withLock { () -> WaiterEntry? in
                if !waiters.isEmpty {
                    return waiters.removeFirst()
                }
                isPrompting = false
                return nil
            }
            guard let next else {
                return
            }
            next.cancelTimer()
            if next.once.resume(returning: ()) {
                return
            }
        }
    }
}
