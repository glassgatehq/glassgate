// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "GlassgateMenuBar",
    platforms: [.macOS(.v14)],
    targets: [
        .target(
            name: "GlassgateCore",
            path: "Sources/Core"
        ),
        .executableTarget(
            name: "GlassgateMenuBar",
            dependencies: ["GlassgateCore"],
            path: "Sources/App"
        ),
        .testTarget(
            name: "GlassgateCoreTests",
            dependencies: ["GlassgateCore"],
            path: "Tests/GlassgateCoreTests"
        )
    ]
)
