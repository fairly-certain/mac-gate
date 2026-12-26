import AppKit
import ApplicationServices
import Foundation

public struct AppTargetInfo: Sendable {
    public let pid: Int32
    public let appName: String?
    public let bundleID: String?

    public init(pid: Int32, appName: String?, bundleID: String?) {
        self.pid = pid
        self.appName = appName
        self.bundleID = bundleID
    }
}

public final class AccessibilityProvider: @unchecked Sendable {
    // kAXTrustedCheckOptionPrompt is imported as a mutable C global CFString in Swift 6,
    // which fails strict concurrency checks. Its documented constant value is stable.
    private static let trustedCheckOptionPromptKey = "AXTrustedCheckOptionPrompt"
    private static let maxValueLength = 200

    public init() {}

    public func permissionStatus() -> PermissionStatus {
        AXIsProcessTrusted() ? .granted : .denied
    }

    @discardableResult
    public func requestPermission(prompt: Bool) -> Bool {
        let options = [Self.trustedCheckOptionPromptKey: prompt] as CFDictionary
        return AXIsProcessTrustedWithOptions(options)
    }

    public func frontmostAppInfo() -> AppTargetInfo? {
        guard let app = NSWorkspace.shared.frontmostApplication else {
            return nil
        }
        return AppTargetInfo(
            pid: app.processIdentifier,
            appName: app.localizedName,
            bundleID: app.bundleIdentifier
        )
    }

    public func appInfo(forPID pid: Int32) -> AppTargetInfo? {
        guard let app = NSRunningApplication(processIdentifier: pid) else {
            return nil
        }
        return AppTargetInfo(
            pid: app.processIdentifier,
            appName: app.localizedName,
            bundleID: app.bundleIdentifier
        )
    }

    public func appInfo(atPoint x: Double, y: Double) -> AppTargetInfo? {
        guard x.isFinite, y.isFinite else {
            return nil
        }
        let point = CGPoint(x: x, y: y)

        if let windowList = CGWindowListCopyWindowInfo(
            [.optionOnScreenOnly, .excludeDesktopElements],
            kCGNullWindowID
        ) as? [[String: Any]] {
            for entry in windowList {
                let layer = (entry[kCGWindowLayer as String] as? NSNumber)?.intValue ?? -1
                guard layer >= 0 else { continue }

                if let alpha = (entry[kCGWindowAlpha as String] as? NSNumber)?.doubleValue, alpha <= 0 {
                    continue
                }

                guard let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
                      let bounds = CGRect(dictionaryRepresentation: boundsDict),
                      bounds.contains(point) else {
                    continue
                }

                guard let ownerPID = (entry[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value,
                      ownerPID > 0 else {
                    continue
                }

                if let info = appInfo(forPID: ownerPID) {
                    return info
                }
                return AppTargetInfo(
                    pid: ownerPID,
                    appName: entry[kCGWindowOwnerName as String] as? String,
                    bundleID: nil
                )
            }
        }

        if AXIsProcessTrusted() {
            let systemWide = AXUIElementCreateSystemWide()
            var element: AXUIElement?
            let err = AXUIElementCopyElementAtPosition(systemWide, Float(x), Float(y), &element)
            if err == .success, let element {
                var pid: pid_t = 0
                if AXUIElementGetPid(element, &pid) == .success {
                    return appInfo(forPID: pid)
                }
            }
        }

        return nil
    }

    public func focusedInfo(maxDepth: Int, maxNodes: Int) throws -> JSONValue {
        try requireTrusted()

        let clampedDepth = max(1, min(8, maxDepth))
        let clampedNodes = max(1, min(300, maxNodes))

        let systemWide = AXUIElementCreateSystemWide()
        let appInfo = resolveFocusedApplication(systemWide: systemWide)
        guard let appElement = appInfo.element else {
            throw GateError(code: "not_found", message: "No focused application available")
        }

        let focusedWindow = copyElementAttribute(appElement, kAXFocusedWindowAttribute)
        let focusedElement = copyElementAttribute(appElement, kAXFocusedUIElementAttribute)
            ?? copyElementAttribute(systemWide, kAXFocusedUIElementAttribute)

        var appObject: [String: JSONValue] = [
            "pid": appInfo.pid.map { .int(Int64($0)) } ?? .null,
            "name": appInfo.name.map(JSONValue.string) ?? .null,
            "bundle_id": appInfo.bundleID.map(JSONValue.string) ?? .null
        ]
        if let appTitle = copyStringAttribute(appElement, kAXTitleAttribute) {
            appObject["title"] = .string(appTitle)
        }

        let windowJSON: JSONValue = focusedWindow.map(describeWindow) ?? .null
        let elementJSON: JSONValue = focusedElement.map(describeFocusedElement) ?? .null

        let treeRoot = focusedWindow ?? appElement
        var remainingNodes = clampedNodes
        let treeJSON = buildTree(
            element: treeRoot,
            depth: 0,
            maxDepth: clampedDepth,
            remainingNodes: &remainingNodes
        ) ?? .null

        return .object([
            "app": .object(appObject),
            "focused_window": windowJSON,
            "focused_element": elementJSON,
            "tree": treeJSON,
            "max_depth": .int(Int64(clampedDepth)),
            "max_nodes": .int(Int64(clampedNodes)),
            "nodes_visited": .int(Int64(clampedNodes - remainingNodes))
        ])
    }

    public func listWindows(maxApps: Int) throws -> JSONValue {
        try listWindows(maxApps: maxApps, allowedApps: nil)
    }

    public func listWindows(maxApps: Int, allowedApps: [String]?) throws -> JSONValue {
        try requireTrusted()

        let clampedApps = max(1, min(100, maxApps))
        let allowedSet: Set<String>? = allowedApps.map { apps in
            Set(apps.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
        }

        let regularApps = NSWorkspace.shared.runningApplications
            .filter { app in
                guard app.activationPolicy == .regular else { return false }
                guard let allowedSet else { return true }
                guard !allowedSet.isEmpty else { return false }
                let nameMatch = app.localizedName
                    .map { allowedSet.contains($0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) } ?? false
                let bundleMatch = app.bundleIdentifier
                    .map { allowedSet.contains($0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) } ?? false
                return nameMatch || bundleMatch
            }
            .prefix(clampedApps)

        var results: [JSONValue] = []
        for app in regularApps {
            let pid = app.processIdentifier
            let appElement = AXUIElementCreateApplication(pid)
            let windows = copyElementArrayAttribute(appElement, kAXWindowsAttribute)
            for window in windows {
                let title = copyStringAttribute(window, kAXTitleAttribute)
                let role = copyStringAttribute(window, kAXRoleAttribute)
                let minimized = copyBoolAttribute(window, kAXMinimizedAttribute) ?? false
                let frame = copyFrameJSON(window)

                results.append(.object([
                    "pid": .int(Int64(pid)),
                    "app_name": app.localizedName.map(JSONValue.string) ?? .null,
                    "bundle_id": app.bundleIdentifier.map(JSONValue.string) ?? .null,
                    "title": title.map(JSONValue.string) ?? .null,
                    "role": role.map(JSONValue.string) ?? .null,
                    "minimized": .bool(minimized),
                    "frame": frame ?? .null
                ]))
            }
        }

        return .array(results)
    }

    public func performAction(
        action: String,
        pid: Int32?,
        windowTitle: String?,
        role: String?,
        title: String?
    ) throws -> JSONValue {
        try requireTrusted()

        let normalizedAction = action.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let systemWide = AXUIElementCreateSystemWide()
        let targetApp: AXUIElement
        let resolvedPID: Int32?

        if let pid {
            targetApp = AXUIElementCreateApplication(pid)
            resolvedPID = pid
        } else {
            let focused = resolveFocusedApplication(systemWide: systemWide)
            guard let appElement = focused.element else {
                throw GateError(code: "not_found", message: "No focused application available")
            }
            targetApp = appElement
            resolvedPID = focused.pid
        }

        switch normalizedAction {
        case "raise":
            let targetWindow = try findWindowToRaise(
                appElement: targetApp,
                windowTitle: windowTitle
            )
            let err = AXUIElementPerformAction(targetWindow, kAXRaiseAction as CFString)
            guard err == .success else {
                throw GateError(
                    code: "ax_error",
                    message: "kAXRaiseAction failed with AXError \(err.rawValue)"
                )
            }
            let actualTitle = copyStringAttribute(targetWindow, kAXTitleAttribute)
            return .object([
                "action": .string("raise"),
                "pid": resolvedPID.map { .int(Int64($0)) } ?? .null,
                "window_title": actualTitle.map(JSONValue.string) ?? .null
            ])

        case "press":
            let cleanRole = nonEmpty(role)
            let cleanTitle = nonEmpty(title)
            guard cleanRole != nil || cleanTitle != nil else {
                throw GateError(
                    code: "invalid_params",
                    message: "press action requires at least one of 'role' or 'title'"
                )
            }

            guard let targetElement = findElementToPress(
                appElement: targetApp,
                role: cleanRole,
                title: cleanTitle
            ) else {
                throw GateError(
                    code: "not_found",
                    message: "No matching UI element found for press action"
                )
            }

            let err = AXUIElementPerformAction(targetElement, kAXPressAction as CFString)
            guard err == .success else {
                throw GateError(
                    code: "ax_error",
                    message: "kAXPressAction failed with AXError \(err.rawValue)"
                )
            }

            let matchedRole = copyStringAttribute(targetElement, kAXRoleAttribute)
            let matchedTitle = copyStringAttribute(targetElement, kAXTitleAttribute)
                ?? copyStringAttribute(targetElement, kAXDescriptionAttribute)
            return .object([
                "action": .string("press"),
                "pid": resolvedPID.map { .int(Int64($0)) } ?? .null,
                "role": matchedRole.map(JSONValue.string) ?? .null,
                "title": matchedTitle.map(JSONValue.string) ?? .null
            ])

        default:
            throw GateError(
                code: "invalid_params",
                message: "Unsupported ax.action '\(action)'; expected 'raise' or 'press'"
            )
        }
    }

    public func click(x: Double, y: Double, button: String, clicks: Int) throws -> JSONValue {
        try requireTrusted()

        guard x.isFinite, y.isFinite else {
            throw GateError(code: "invalid_params", message: "Click coordinates must be finite numbers")
        }

        let normalizedButton = button.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let downType: CGEventType
        let upType: CGEventType
        let cgButton: CGMouseButton

        switch normalizedButton {
        case "left":
            downType = .leftMouseDown
            upType = .leftMouseUp
            cgButton = .left
        case "right":
            downType = .rightMouseDown
            upType = .rightMouseUp
            cgButton = .right
        case "center":
            downType = .otherMouseDown
            upType = .otherMouseUp
            cgButton = .center
        default:
            throw GateError(
                code: "invalid_params",
                message: "Unsupported mouse button '\(button)'; expected 'left', 'right', or 'center'"
            )
        }

        let clampedClicks = max(1, min(3, clicks))
        let point = CGPoint(x: x, y: y)

        guard let moveEvent = CGEvent(
            mouseEventSource: nil,
            mouseType: .mouseMoved,
            mouseCursorPosition: point,
            mouseButton: cgButton
        ) else {
            throw GateError(code: "cg_event_error", message: "Failed to create mouseMoved CGEvent")
        }
        moveEvent.post(tap: .cghidEventTap)
        usleep(5_000)

        for clickState in 1...clampedClicks {
            guard let downEvent = CGEvent(
                mouseEventSource: nil,
                mouseType: downType,
                mouseCursorPosition: point,
                mouseButton: cgButton
            ), let upEvent = CGEvent(
                mouseEventSource: nil,
                mouseType: upType,
                mouseCursorPosition: point,
                mouseButton: cgButton
            ) else {
                throw GateError(code: "cg_event_error", message: "Failed to create mouse click CGEvent")
            }

            downEvent.setIntegerValueField(.mouseEventClickState, value: Int64(clickState))
            upEvent.setIntegerValueField(.mouseEventClickState, value: Int64(clickState))
            downEvent.post(tap: .cghidEventTap)
            upEvent.post(tap: .cghidEventTap)

            if clickState < clampedClicks {
                usleep(20_000)
            }
        }

        return .object([
            "clicked": .bool(true),
            "x": .double(x),
            "y": .double(y),
            "button": .string(normalizedButton),
            "clicks": .int(Int64(clampedClicks))
        ])
    }

    public func typeText(text: String, delayMs: Int) throws -> JSONValue {
        try requireTrusted()

        guard !text.isEmpty, text.count <= 4096 else {
            throw GateError(
                code: "invalid_params",
                message: "text length must be between 1 and 4096 characters"
            )
        }

        let clampedDelayMs = max(0, min(100, delayMs))
        guard text.count * clampedDelayMs <= 60_000 else {
            throw GateError(
                code: "invalid_params",
                message: "Typing request exceeds 60s maximum duration (reduce text length or delay_ms)"
            )
        }

        for character in text {
            if character == "\n" || character == "\r" || character == "\r\n" {
                try postVirtualKey(36, flags: [])
            } else if character == "\t" {
                try postVirtualKey(48, flags: [])
            } else {
                var utf16 = Array(String(character).utf16)
                guard let keyDown = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
                      let keyUp = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) else {
                    throw GateError(code: "cg_event_error", message: "Failed to create keyboard CGEvent")
                }
                keyDown.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
                keyUp.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
                keyDown.post(tap: .cghidEventTap)
                keyUp.post(tap: .cghidEventTap)
            }

            if clampedDelayMs > 0 {
                usleep(useconds_t(clampedDelayMs * 1000))
            }
        }

        return .object([
            "typed": .bool(true),
            "length": .int(Int64(text.count))
        ])
    }

    public func hotkey(key: String, modifiers: [String]) throws -> JSONValue {
        try requireTrusted()

        let normalizedKey = key.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let keyCode = Self.virtualKeyCodes[normalizedKey] else {
            throw GateError(
                code: "invalid_params",
                message: "Unknown key '\(key)'"
            )
        }

        var flags: CGEventFlags = []
        for modifier in modifiers {
            let normalizedMod = modifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            switch normalizedMod {
            case "cmd", "command", "meta":
                flags.insert(.maskCommand)
            case "ctrl", "control":
                flags.insert(.maskControl)
            case "opt", "option", "alt":
                flags.insert(.maskAlternate)
            case "shift":
                flags.insert(.maskShift)
            case "fn":
                flags.insert(.maskSecondaryFn)
            default:
                throw GateError(
                    code: "invalid_params",
                    message: "Unknown modifier '\(modifier)'"
                )
            }
        }

        try postVirtualKey(keyCode, flags: flags)

        return .object([
            "pressed": .bool(true),
            "key": .string(key),
            "modifiers": .array(modifiers.map(JSONValue.string))
        ])
    }

    private func postVirtualKey(_ keyCode: CGKeyCode, flags: CGEventFlags) throws {
        guard let keyDown = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: false) else {
            throw GateError(code: "cg_event_error", message: "Failed to create keyboard CGEvent")
        }
        keyDown.flags = flags
        keyUp.flags = flags
        keyDown.post(tap: .cghidEventTap)
        keyUp.post(tap: .cghidEventTap)
    }

    private static let virtualKeyCodes: [String: CGKeyCode] = [
        // Letters (US ANSI)
        "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
        "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17,
        "o": 31, "u": 32, "i": 34, "p": 35, "l": 37, "j": 38, "k": 40, "n": 45, "m": 46,
        // Digits
        "1": 18, "2": 19, "3": 20, "4": 21, "6": 22, "5": 23, "9": 25, "7": 26, "8": 28, "0": 29,
        // Punctuation
        "=": 24, "-": 27, "]": 30, "[": 33, "'": 39, ";": 41, "\\": 42, ",": 43, "/": 44, ".": 47, "`": 50,
        // Control & whitespace
        "return": 36, "enter": 36,
        "tab": 48,
        "space": 49,
        "delete": 51, "backspace": 51,
        "escape": 53, "esc": 53,
        "forwarddelete": 117,
        // Navigation
        "left": 123, "right": 124, "down": 125, "up": 126,
        "home": 115, "end": 119, "pageup": 116, "pagedown": 121,
        // Function keys
        "f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97,
        "f7": 98, "f8": 100, "f9": 101, "f10": 109, "f11": 103, "f12": 111
    ]

    // MARK: - Helpers

    private func requireTrusted() throws {
        guard AXIsProcessTrusted() else {
            throw GateError(
                code: "permission_denied",
                message: "Accessibility permission not granted to MacGate"
            )
        }
    }

    private func resolveFocusedApplication(
        systemWide: AXUIElement
    ) -> (element: AXUIElement?, pid: Int32?, name: String?, bundleID: String?) {
        if let app = NSWorkspace.shared.frontmostApplication {
            let pid = app.processIdentifier
            return (
                element: AXUIElementCreateApplication(pid),
                pid: pid,
                name: app.localizedName,
                bundleID: app.bundleIdentifier
            )
        }

        guard let appElement = copyElementAttribute(systemWide, kAXFocusedApplicationAttribute) else {
            return (nil, nil, nil, nil)
        }

        var pid: pid_t = 0
        let pidResult = AXUIElementGetPid(appElement, &pid)
        let running = pidResult == .success ? NSRunningApplication(processIdentifier: pid) : nil
        return (
            element: appElement,
            pid: pidResult == .success ? pid : nil,
            name: running?.localizedName,
            bundleID: running?.bundleIdentifier
        )
    }

    private func findWindowToRaise(
        appElement: AXUIElement,
        windowTitle: String?
    ) throws -> AXUIElement {
        if let desired = nonEmpty(windowTitle) {
            let windows = copyElementArrayAttribute(appElement, kAXWindowsAttribute)
            if let exact = windows.first(where: {
                copyStringAttribute($0, kAXTitleAttribute) == desired
            }) {
                return exact
            }
            throw GateError(
                code: "not_found",
                message: "No window found matching title '\(desired)'"
            )
        }

        if let focused = copyElementAttribute(appElement, kAXFocusedWindowAttribute) {
            return focused
        }
        if let first = copyElementArrayAttribute(appElement, kAXWindowsAttribute).first {
            return first
        }
        throw GateError(code: "not_found", message: "No window found to raise")
    }

    private func findElementToPress(
        appElement: AXUIElement,
        role: String?,
        title: String?
    ) -> AXUIElement? {
        var roots: [AXUIElement] = []
        if let focusedWindow = copyElementAttribute(appElement, kAXFocusedWindowAttribute) {
            roots.append(focusedWindow)
        }
        let allWindows = copyElementArrayAttribute(appElement, kAXWindowsAttribute)
        for window in allWindows where !roots.contains(where: { CFEqual($0, window) }) {
            roots.append(window)
        }
        if roots.isEmpty {
            roots.append(appElement)
        }

        var remaining = 400
        for root in roots {
            if let found = searchElement(
                root,
                role: role,
                title: title,
                depth: 0,
                maxDepth: 8,
                remainingNodes: &remaining
            ) {
                return found
            }
            if remaining <= 0 {
                break
            }
        }
        return nil
    }

    private func searchElement(
        _ element: AXUIElement,
        role: String?,
        title: String?,
        depth: Int,
        maxDepth: Int,
        remainingNodes: inout Int
    ) -> AXUIElement? {
        guard remainingNodes > 0 else { return nil }
        remainingNodes -= 1

        let elRole = copyStringAttribute(element, kAXRoleAttribute)
        let elTitle = copyStringAttribute(element, kAXTitleAttribute)
        let elDescription = copyStringAttribute(element, kAXDescriptionAttribute)

        let roleMatches = (role == nil) || (elRole == role)
        let titleMatches = (title == nil) || (elTitle == title) || (elTitle == nil && elDescription == title)
        if roleMatches && titleMatches {
            return element
        }

        guard depth < maxDepth, remainingNodes > 0 else { return nil }
        for child in copyElementArrayAttribute(element, kAXChildrenAttribute) {
            if let match = searchElement(
                child,
                role: role,
                title: title,
                depth: depth + 1,
                maxDepth: maxDepth,
                remainingNodes: &remainingNodes
            ) {
                return match
            }
            if remainingNodes <= 0 {
                break
            }
        }
        return nil
    }

    private func describeWindow(_ window: AXUIElement) -> JSONValue {
        .object([
            "title": copyStringAttribute(window, kAXTitleAttribute).map(JSONValue.string) ?? .null,
            "role": copyStringAttribute(window, kAXRoleAttribute).map(JSONValue.string) ?? .null,
            "frame": copyFrameJSON(window) ?? .null
        ])
    }

    private func describeFocusedElement(_ element: AXUIElement) -> JSONValue {
        .object([
            "role": copyStringAttribute(element, kAXRoleAttribute).map(JSONValue.string) ?? .null,
            "subrole": copyStringAttribute(element, kAXSubroleAttribute).map(JSONValue.string) ?? .null,
            "title": copyStringAttribute(element, kAXTitleAttribute).map(JSONValue.string) ?? .null,
            "description": copyStringAttribute(element, kAXDescriptionAttribute).map(JSONValue.string) ?? .null,
            "value": copyTruncatedValueJSON(element),
            "frame": copyFrameJSON(element) ?? .null
        ])
    }

    private func buildTree(
        element: AXUIElement,
        depth: Int,
        maxDepth: Int,
        remainingNodes: inout Int
    ) -> JSONValue? {
        guard remainingNodes > 0 else { return nil }
        remainingNodes -= 1

        let role = copyStringAttribute(element, kAXRoleAttribute)
        let title = copyStringAttribute(element, kAXTitleAttribute)
        let description = copyStringAttribute(element, kAXDescriptionAttribute)
        let enabled = copyBoolAttribute(element, kAXEnabledAttribute)
        let frame = copyFrameJSON(element)

        var childrenJSON: [JSONValue] = []
        if depth < maxDepth && remainingNodes > 0 {
            let children = copyElementArrayAttribute(element, kAXChildrenAttribute)
            for child in children {
                guard remainingNodes > 0 else { break }
                if let node = buildTree(
                    element: child,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    remainingNodes: &remainingNodes
                ) {
                    childrenJSON.append(node)
                }
            }
        }

        return .object([
            "role": role.map(JSONValue.string) ?? .null,
            "title": title.map(JSONValue.string) ?? .null,
            "description": description.map(JSONValue.string) ?? .null,
            "enabled": enabled.map(JSONValue.bool) ?? .null,
            "frame": frame ?? .null,
            "children": .array(childrenJSON)
        ])
    }

    // MARK: - AX Attribute Helpers

    private func copyAttribute(_ element: AXUIElement, _ attribute: String) -> CFTypeRef? {
        var value: CFTypeRef?
        let err = AXUIElementCopyAttributeValue(element, attribute as CFString, &value)
        guard err == .success else { return nil }
        return value
    }

    private func copyStringAttribute(_ element: AXUIElement, _ attribute: String) -> String? {
        guard let ref = copyAttribute(element, attribute),
              CFGetTypeID(ref) == CFStringGetTypeID() else {
            return nil
        }
        return (ref as! CFString) as String
    }

    private func copyBoolAttribute(_ element: AXUIElement, _ attribute: String) -> Bool? {
        guard let ref = copyAttribute(element, attribute),
              CFGetTypeID(ref) == CFBooleanGetTypeID() else {
            return nil
        }
        return CFBooleanGetValue((ref as! CFBoolean))
    }

    private func copyElementAttribute(_ element: AXUIElement, _ attribute: String) -> AXUIElement? {
        guard let ref = copyAttribute(element, attribute),
              CFGetTypeID(ref) == AXUIElementGetTypeID() else {
            return nil
        }
        return (ref as! AXUIElement)
    }

    private func copyElementArrayAttribute(_ element: AXUIElement, _ attribute: String) -> [AXUIElement] {
        guard let ref = copyAttribute(element, attribute),
              CFGetTypeID(ref) == CFArrayGetTypeID() else {
            return []
        }
        let array = ref as! CFArray
        let count = CFArrayGetCount(array)
        var result: [AXUIElement] = []
        result.reserveCapacity(count)
        for index in 0..<count {
            guard let ptr = CFArrayGetValueAtIndex(array, index) else { continue }
            let item = Unmanaged<CFTypeRef>.fromOpaque(ptr).takeUnretainedValue()
            if CFGetTypeID(item) == AXUIElementGetTypeID() {
                result.append(item as! AXUIElement)
            }
        }
        return result
    }

    private func copyTruncatedValueJSON(_ element: AXUIElement) -> JSONValue {
        guard let ref = copyAttribute(element, kAXValueAttribute) else {
            return .null
        }
        let typeID = CFGetTypeID(ref)
        if typeID == CFStringGetTypeID() {
            let str = (ref as! CFString) as String
            if str.count > Self.maxValueLength {
                return .string(String(str.prefix(Self.maxValueLength)))
            }
            return .string(str)
        }
        if typeID == CFBooleanGetTypeID() {
            return .bool(CFBooleanGetValue((ref as! CFBoolean)))
        }
        if typeID == CFNumberGetTypeID() {
            let number = ref as! NSNumber
            if CFNumberIsFloatType((ref as! CFNumber)) {
                return .double(number.doubleValue)
            }
            return .int(number.int64Value)
        }
        return .null
    }

    private func copyPointAttribute(_ element: AXUIElement, _ attribute: String) -> CGPoint? {
        guard let ref = copyAttribute(element, attribute),
              CFGetTypeID(ref) == AXValueGetTypeID() else {
            return nil
        }
        let axValue = ref as! AXValue
        guard AXValueGetType(axValue) == .cgPoint else { return nil }
        var point = CGPoint.zero
        guard AXValueGetValue(axValue, .cgPoint, &point) else { return nil }
        return point
    }

    private func copySizeAttribute(_ element: AXUIElement, _ attribute: String) -> CGSize? {
        guard let ref = copyAttribute(element, attribute),
              CFGetTypeID(ref) == AXValueGetTypeID() else {
            return nil
        }
        let axValue = ref as! AXValue
        guard AXValueGetType(axValue) == .cgSize else { return nil }
        var size = CGSize.zero
        guard AXValueGetValue(axValue, .cgSize, &size) else { return nil }
        return size
    }

    private func copyFrameJSON(_ element: AXUIElement) -> JSONValue? {
        guard let origin = copyPointAttribute(element, kAXPositionAttribute),
              let size = copySizeAttribute(element, kAXSizeAttribute) else {
            return nil
        }
        return .object([
            "x": .double(Double(origin.x)),
            "y": .double(Double(origin.y)),
            "width": .double(Double(size.width)),
            "height": .double(Double(size.height))
        ])
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value
    }
}
