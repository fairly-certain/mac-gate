import Foundation

/// Tracks live streaming and long-running capture sessions so token revocation
/// and runtime pause can synchronously seal buffers, emit a stop event, tear
/// down hardware capture, and close the peer connection.
public final class ActiveStreamRegistry: @unchecked Sendable {
    public struct StreamRecord: Sendable {
        public let streamID: String
        public let kind: String
        public let tokenID: String?
        public let tokenHash: String?
        public let tokenName: String?
        public let onAbort: @Sendable (_ reason: String) -> Void
    }

    private let lock = NSLock()
    private var entries: [String: StreamRecord] = [:]

    public init() {}

    public var activeCount: Int {
        lock.withLock { entries.count }
    }

    public var activeStreamIDs: [String] {
        lock.withLock { Array(entries.keys).sorted() }
    }

    public func activeCount(kind: String) -> Int {
        lock.withLock {
            entries.values.reduce(0) { $0 + ($1.kind == kind ? 1 : 0) }
        }
    }

    public func register(
        streamID: String,
        kind: String = "stream",
        tokenID: String? = nil,
        tokenHash: String? = nil,
        tokenName: String? = nil,
        onAbort: @escaping @Sendable (_ reason: String) -> Void
    ) {
        let displaced = lock.withLock { () -> StreamRecord? in
            let prev = entries[streamID]
            entries[streamID] = StreamRecord(
                streamID: streamID,
                kind: kind,
                tokenID: tokenID?.lowercased(),
                tokenHash: tokenHash?.lowercased(),
                tokenName: tokenName,
                onAbort: onAbort
            )
            return prev
        }
        displaced?.onAbort("replaced")
    }

    public func unregister(streamID: String) {
        _ = lock.withLock {
            entries.removeValue(forKey: streamID)
        }
    }

    /// Removes the stream entry atomically and invokes its teardown callback at most once.
    @discardableResult
    public func abort(streamID: String, reason: String) -> Bool {
        let entry = lock.withLock {
            entries.removeValue(forKey: streamID)
        }
        guard let entry else {
            return false
        }
        entry.onAbort(reason)
        return true
    }

    /// Aborts every active stream owned by any of the specified token IDs or token hashes.
    @discardableResult
    public func abortMatching(
        tokenIDs: Set<String>,
        tokenHashes: Set<String> = [],
        reason: String = "token_revoked"
    ) -> Int {
        let normalizedIDs = Set(tokenIDs.map { $0.lowercased() }.filter { !$0.isEmpty })
        let normalizedHashes = Set(tokenHashes.map { $0.lowercased() }.filter { !$0.isEmpty })
        guard !normalizedIDs.isEmpty || !normalizedHashes.isEmpty else {
            return 0
        }

        let matched = lock.withLock { () -> [StreamRecord] in
            var removed: [StreamRecord] = []
            for (id, entry) in entries {
                let idMatch = entry.tokenID.map { normalizedIDs.contains($0) } ?? false
                let hashMatch = entry.tokenHash.map { normalizedHashes.contains($0) } ?? false
                if idMatch || hashMatch {
                    removed.append(entry)
                    entries.removeValue(forKey: id)
                }
            }
            return removed
        }

        for entry in matched {
            entry.onAbort(reason)
        }
        return matched.count
    }

    /// Aborts every registered active stream immediately (used by Pause and shutdown).
    @discardableResult
    public func abortAll(reason: String) -> Int {
        let all = lock.withLock { () -> [StreamRecord] in
            let current = Array(entries.values)
            entries.removeAll()
            return current
        }
        for entry in all {
            entry.onAbort(reason)
        }
        return all.count
    }
}
