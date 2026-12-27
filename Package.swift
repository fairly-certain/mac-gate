// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacGate",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "MacGateCore", targets: ["MacGateCore"]),
        .executable(name: "MacGate", targets: ["MacGate"]),
        .executable(name: "macgate-cli", targets: ["MacGateCLI"]),
        .executable(name: "macgate-direct-vs-gate", targets: ["DirectVsGateTest"])
    ],
    targets: [
        .target(
            name: "MacGateCore",
            path: "Sources/MacGateCore",
            linkerSettings: [
                .linkedFramework("AVFoundation"),
                .linkedFramework("CoreAudio"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("CoreImage"),
                .linkedFramework("ScreenCaptureKit"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("AppKit"),
                .linkedFramework("Security"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("ServiceManagement"),
                .linkedFramework("ImageIO"),
                .linkedFramework("UniformTypeIdentifiers")
            ]
        ),
        .executableTarget(
            name: "MacGate",
            dependencies: ["MacGateCore"],
            path: "Sources/MacGate",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI")
            ]
        ),
        .executableTarget(
            name: "MacGateCLI",
            path: "Sources/MacGateCLI"
        ),
        .executableTarget(
            name: "DirectVsGateTest",
            path: "Sources/DirectVsGateTest",
            linkerSettings: [
                .linkedFramework("AVFoundation"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("CoreGraphics")
            ]
        ),
        .testTarget(
            name: "MacGateTests",
            dependencies: ["MacGateCore"],
            path: "Tests/MacGateTests"
        )
    ]
)
