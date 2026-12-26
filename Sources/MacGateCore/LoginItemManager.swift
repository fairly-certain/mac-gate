import Foundation
import ServiceManagement

public final class LoginItemManager: @unchecked Sendable {
    private var isAppBundle: Bool {
        Bundle.main.bundleURL.pathExtension == "app"
    }

    public init() {}

    public func status() -> LoginItemState {
        guard isAppBundle else {
            return .unavailable
        }
        switch SMAppService.mainApp.status {
        case .enabled:
            return .enabled
        case .notRegistered, .notFound:
            return .notRegistered
        case .requiresApproval:
            return .requiresApproval
        @unknown default:
            return .unavailable
        }
    }

    public func setEnabled(_ enabled: Bool) throws -> LoginItemState {
        guard isAppBundle else {
            return .unavailable
        }
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
        return status()
    }
}
