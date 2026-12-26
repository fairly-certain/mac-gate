import Darwin
import Foundation

public struct TailscalePeerInfo: Sendable {
    public let hostName: String
    public let dnsName: String?
    public let userLogin: String?

    public init(hostName: String, dnsName: String?, userLogin: String?) {
        self.hostName = hostName
        self.dnsName = dnsName
        self.userLogin = userLogin
    }
}

public final class TailscaleHelper: @unchecked Sendable {
    private static let candidatePaths = [
        "/usr/local/bin/tailscale",
        "/opt/homebrew/bin/tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ]
    private static let commandTimeout: TimeInterval = 2.0
    private static let serveCacheTTL: TimeInterval = 15.0
    private static let whoisCacheHitTTL: TimeInterval = 300.0
    private static let whoisCacheMissTTL: TimeInterval = 60.0
    private static let whoisMaxCacheEntries = 128

    private struct ServeCacheEntry {
        let url: String?
        let expiresAt: TimeInterval
    }

    private struct WhoisCacheEntry {
        let info: TailscalePeerInfo?
        let cachedAt: TimeInterval
        let expiresAt: TimeInterval
    }

    private let lock = NSLock()
    private var serveCache: [UInt16: ServeCacheEntry] = [:]
    private var whoisCache: [String: WhoisCacheEntry] = [:]

    public init() {}

    public func localHostName() -> String {
        if let localized = Host.current().localizedName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !localized.isEmpty {
            return localized
        }
        return ProcessInfo.processInfo.hostName
    }

    public func detectServeURL(localPort: UInt16) -> String? {
        let now = ProcessInfo.processInfo.systemUptime
        lock.lock()
        if let entry = serveCache[localPort], entry.expiresAt > now {
            lock.unlock()
            return entry.url
        }
        lock.unlock()

        let detected = queryServeURL(localPort: localPort)

        lock.lock()
        serveCache[localPort] = ServeCacheEntry(url: detected, expiresAt: ProcessInfo.processInfo.systemUptime + Self.serveCacheTTL)
        lock.unlock()

        return detected
    }

    public func whois(ip: String) -> TailscalePeerInfo? {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidIPAddress(trimmed) else {
            return nil
        }

        let now = ProcessInfo.processInfo.systemUptime
        lock.lock()
        if let entry = whoisCache[trimmed], entry.expiresAt > now {
            lock.unlock()
            return entry.info
        }
        lock.unlock()

        let resolved = queryWhois(ip: trimmed)
        let storeTime = ProcessInfo.processInfo.systemUptime
        let ttl = resolved != nil ? Self.whoisCacheHitTTL : Self.whoisCacheMissTTL

        lock.lock()
        if whoisCache[trimmed] == nil && whoisCache.count >= Self.whoisMaxCacheEntries {
            evictWhoisEntriesLocked(now: storeTime)
        }
        whoisCache[trimmed] = WhoisCacheEntry(info: resolved, cachedAt: storeTime, expiresAt: storeTime + ttl)
        lock.unlock()

        return resolved
    }

    private func evictWhoisEntriesLocked(now: TimeInterval) {
        whoisCache = whoisCache.filter { $0.value.expiresAt > now }
        while whoisCache.count >= Self.whoisMaxCacheEntries {
            guard let oldestKey = whoisCache.min(by: { $0.value.cachedAt < $1.value.cachedAt })?.key else {
                break
            }
            whoisCache.removeValue(forKey: oldestKey)
        }
    }

    private func locateBinary() -> String? {
        let fm = FileManager.default
        for path in Self.candidatePaths where fm.isExecutableFile(atPath: path) {
            return path
        }
        return nil
    }

    private func queryServeURL(localPort: UInt16) -> String? {
        guard let binaryPath = locateBinary(),
              let output = runProcess(binaryPath: binaryPath, arguments: ["serve", "status", "--json"], timeout: Self.commandTimeout),
              !output.isEmpty,
              let root = (try? JSONSerialization.jsonObject(with: output)) as? [String: Any],
              let webMap = root["Web"] as? [String: Any] else {
            return nil
        }

        for webKey in webMap.keys.sorted() {
            guard let webEntry = webMap[webKey] as? [String: Any],
                  let handlers = webEntry["Handlers"] as? [String: Any] else {
                continue
            }
            for handlerValue in handlers.values {
                guard let handlerDict = handlerValue as? [String: Any],
                      let proxy = handlerDict["Proxy"] as? String else {
                    continue
                }
                if Self.proxyMatchesLocalPort(proxy, port: localPort) {
                    return Self.formatServeURL(webKey: webKey)
                }
            }
        }
        return nil
    }

    private func queryWhois(ip: String) -> TailscalePeerInfo? {
        guard let binaryPath = locateBinary(),
              let output = runProcess(binaryPath: binaryPath, arguments: ["whois", "--json", ip], timeout: Self.commandTimeout),
              !output.isEmpty,
              let root = (try? JSONSerialization.jsonObject(with: output)) as? [String: Any] else {
            return nil
        }

        let node = root["Node"] as? [String: Any]
        let hostinfo = node?["Hostinfo"] as? [String: Any]
        let userProfile = root["UserProfile"] as? [String: Any]

        let rawDNS = Self.nonEmptyString(node?["Name"] as? String)?
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let dnsName = (rawDNS?.isEmpty == false) ? rawDNS : nil
        let userLogin = Self.nonEmptyString(userProfile?["LoginName"] as? String)

        let hostName = Self.nonEmptyString(node?["ComputedName"] as? String)
            ?? Self.nonEmptyString(hostinfo?["Hostname"] as? String)
            ?? dnsName.flatMap { Self.nonEmptyString($0.split(separator: ".").first.map(String.init)) }

        guard let finalHostName = hostName else {
            return nil
        }

        return TailscalePeerInfo(hostName: finalHostName, dnsName: dnsName, userLogin: userLogin)
    }

    private func runProcess(binaryPath: String, arguments: [String], timeout: TimeInterval) -> Data? {
        let process = Process()
        let stdoutPipe = Pipe()
        process.executableURL = URL(fileURLWithPath: binaryPath)
        process.arguments = arguments
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice

        let exitSem = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exitSem.signal()
        }

        do {
            try process.run()
        } catch {
            try? stdoutPipe.fileHandleForReading.close()
            try? stdoutPipe.fileHandleForWriting.close()
            return nil
        }

        // Close parent's write end so reader sees EOF once child exits.
        try? stdoutPipe.fileHandleForWriting.close()

        let readHandle = stdoutPipe.fileHandleForReading
        let outputBox = DataBox()
        let readSem = DispatchSemaphore(value: 0)

        DispatchQueue.global(qos: .utility).async {
            defer { try? readHandle.close() }
            let data = readHandle.readDataToEndOfFile()
            outputBox.store(data)
            readSem.signal()
        }

        let waitResult = exitSem.wait(timeout: .now() + timeout)
        if waitResult == .timedOut {
            process.terminate()
            if exitSem.wait(timeout: .now() + 0.25) == .timedOut {
                kill(process.processIdentifier, SIGKILL)
                _ = exitSem.wait(timeout: .now() + 0.25)
            }
            _ = readSem.wait(timeout: .now() + 0.25)
            return nil
        }

        _ = readSem.wait(timeout: .now() + 0.5)

        guard process.terminationStatus == 0 else {
            return nil
        }
        return outputBox.load()
    }

    private static func isValidIPAddress(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 45, !value.hasPrefix("-") else {
            return false
        }
        var v4 = in_addr()
        if inet_pton(AF_INET, value, &v4) == 1 {
            return true
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, value, &v6) == 1 {
            return true
        }
        return false
    }

    private static func proxyMatchesLocalPort(_ proxy: String, port: UInt16) -> Bool {
        let trimmed = proxy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host?.lowercased(),
              host == "127.0.0.1" || host == "localhost",
              let proxyPort = components.port,
              proxyPort == Int(port) else {
            return false
        }
        return true
    }

    private static func formatServeURL(webKey: String) -> String {
        let trimmed = webKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasSuffix(":443") {
            return "https://" + String(trimmed.dropLast(4))
        }
        return "https://" + trimmed
    }

    private static func nonEmptyString(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

private final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?

    func store(_ value: Data) {
        lock.lock()
        data = value
        lock.unlock()
    }

    func load() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}
