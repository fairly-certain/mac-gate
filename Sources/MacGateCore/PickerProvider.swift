import AppKit
import Darwin
import Foundation

public final class PickerProvider: @unchecked Sendable {
    public init() {}

    public func pickFile(
        prompt: String?,
        allowMultiple: Bool,
        canChooseDirectories: Bool,
        openFD: Bool
    ) async throws -> (metadata: JSONValue, fd: Int32?) {
        let trimmedPrompt = prompt?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedPrompt = (trimmedPrompt?.isEmpty == false) ? trimmedPrompt! : "Grant to MacGate"

        guard let urls = await presentOpenPanel(
            prompt: resolvedPrompt,
            allowMultiple: allowMultiple,
            canChooseDirectories: canChooseDirectories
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
        canChooseDirectories: Bool
    ) async -> [URL]? {
        NSApplication.shared.activate()

        let panel = NSOpenPanel()
        panel.prompt = prompt
        panel.allowsMultipleSelection = allowMultiple
        panel.canChooseFiles = true
        panel.canChooseDirectories = canChooseDirectories
        panel.resolvesAliases = true

        return await withCheckedContinuation { continuation in
            panel.begin { response in
                if response == .OK {
                    continuation.resume(returning: panel.urls)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }
}
