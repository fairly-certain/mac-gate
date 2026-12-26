import AppKit
import Darwin
import Foundation

public final class PickerProvider: @unchecked Sendable {
    private static let defaultTimeoutSeconds: Double = 90.0
    private static let minTimeoutSeconds: Double = 5.0
    private static let maxTimeoutSeconds: Double = 300.0

    private final class PanelBox: @unchecked Sendable {
        @MainActor var panel: NSOpenPanel?

        @MainActor init(_ panel: NSOpenPanel) {
            self.panel = panel
        }

        @MainActor func cancel() {
            panel?.cancel(nil)
            panel = nil
        }

        @MainActor func clear() {
            panel = nil
        }
    }

    private final class PickerSession: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<[URL]?, Error>?
        private var timer: DispatchSourceTimer?
        private var settled = false
        private var pendingResult: Result<[URL]?, Error>?

        var isSettled: Bool {
            lock.withLock { settled }
        }

        func attachContinuation(_ cont: CheckedContinuation<[URL]?, Error>) -> Bool {
            let immediate: Result<[URL]?, Error>? = lock.withLock {
                if let pendingResult {
                    self.pendingResult = nil
                    return pendingResult
                }
                if settled {
                    return .failure(GateError(code: "cancelled", message: "File picker request cancelled"))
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

        func setTimer(_ source: DispatchSourceTimer) {
            let shouldCancel = lock.withLock { () -> Bool in
                if settled {
                    return true
                }
                timer = source
                return false
            }
            if shouldCancel {
                source.cancel()
                source.resume()
            } else {
                source.resume()
            }
        }

        @discardableResult
        func finish(with result: Result<[URL]?, Error>) -> Bool {
            let (didWin, cont, timerToCancel) = lock.withLock {
                () -> (Bool, CheckedContinuation<[URL]?, Error>?, DispatchSourceTimer?) in
                if settled {
                    return (false, nil, nil)
                }
                settled = true
                let currentTimer = timer
                timer = nil
                let currentCont = continuation
                continuation = nil
                if currentCont == nil {
                    pendingResult = result
                }
                return (true, currentCont, currentTimer)
            }
            timerToCancel?.cancel()
            cont?.resume(with: result)
            return didWin
        }
    }

    private let timeoutQueue = DispatchQueue(label: "com.macgate.picker.timeout", qos: .userInitiated)

    public init() {}

    public func pickFile(
        prompt: String?,
        allowMultiple: Bool,
        canChooseDirectories: Bool,
        openFD: Bool,
        timeoutSeconds: Double = 90.0
    ) async throws -> (metadata: JSONValue, fd: Int32?) {
        let trimmedPrompt = prompt?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedPrompt = (trimmedPrompt?.isEmpty == false) ? trimmedPrompt! : "Grant to MacGate"

        let effectiveTimeout: Double
        if timeoutSeconds.isFinite && timeoutSeconds > 0 {
            effectiveTimeout = min(max(timeoutSeconds, Self.minTimeoutSeconds), Self.maxTimeoutSeconds)
        } else {
            effectiveTimeout = Self.defaultTimeoutSeconds
        }

        guard let urls = try await presentOpenPanel(
            prompt: resolvedPrompt,
            allowMultiple: allowMultiple,
            canChooseDirectories: canChooseDirectories,
            timeoutSeconds: effectiveTimeout
        ) else {
            let metadata: JSONValue = .object([
                "cancelled": .bool(true),
                "paths": .array([])
            ])
            return (metadata: metadata, fd: nil)
        }

        let paths = urls.map(\.path)
        var openedFD: Int32?

        if openFD, urls.count == 1, !urls[0].hasDirectoryPath {
            let path = urls[0].path
            let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC)
            guard fd >= 0 else {
                let err = String(cString: strerror(errno))
                throw GateError(code: "open_failed", message: "Failed to open selected file: \(err)")
            }

            var st = stat()
            guard fstat(fd, &st) == 0 else {
                let err = String(cString: strerror(errno))
                Darwin.close(fd)
                throw GateError(code: "open_failed", message: "Failed to stat selected file: \(err)")
            }

            guard (st.st_mode & S_IFMT) != S_IFDIR else {
                Darwin.close(fd)
                throw GateError(code: "is_directory", message: "Selected path is a directory and cannot be opened as a file descriptor")
            }

            openedFD = fd
        }

        let metadata: JSONValue = .object([
            "cancelled": .bool(false),
            "paths": .array(paths.map(JSONValue.string))
        ])
        return (metadata: metadata, fd: openedFD)
    }

    @MainActor
    private func presentOpenPanel(
        prompt: String,
        allowMultiple: Bool,
        canChooseDirectories: Bool,
        timeoutSeconds: Double
    ) async throws -> [URL]? {
        if Task.isCancelled {
            throw GateError(code: "cancelled", message: "File picker request cancelled")
        }

        NSApplication.shared.activate()

        let panel = NSOpenPanel()
        panel.prompt = prompt
        panel.allowsMultipleSelection = allowMultiple
        panel.canChooseFiles = true
        panel.canChooseDirectories = canChooseDirectories
        panel.resolvesAliases = true

        let panelBox = PanelBox(panel)
        let session = PickerSession()
        let timeoutLabel = Int(timeoutSeconds.rounded())

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if !session.attachContinuation(continuation) {
                    panelBox.clear()
                    return
                }

                let timer = DispatchSource.makeTimerSource(queue: timeoutQueue)
                timer.schedule(deadline: .now() + timeoutSeconds)
                timer.setEventHandler {
                    let error = GateError(
                        code: "timeout",
                        message: "File picker timed out after \(timeoutLabel)s"
                    )
                    if session.finish(with: .failure(error)) {
                        Task { @MainActor in
                            panelBox.cancel()
                        }
                    }
                }
                session.setTimer(timer)

                if session.isSettled {
                    panelBox.clear()
                    return
                }

                panel.begin { response in
                    let result: Result<[URL]?, Error> = (response == .OK)
                        ? .success(panel.urls)
                        : .success(nil)
                    Task { @MainActor in
                        panelBox.clear()
                    }
                    session.finish(with: result)
                }
            }
        } onCancel: {
            let error = GateError(code: "cancelled", message: "File picker request cancelled")
            if session.finish(with: .failure(error)) {
                Task { @MainActor in
                    panelBox.cancel()
                }
            }
        }
    }
}
