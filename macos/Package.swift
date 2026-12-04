// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "SSHConfigManager",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "SSHConfigManager", path: "Sources/SSHConfigManager"),
        .testTarget(name: "SSHConfigManagerTests", dependencies: ["SSHConfigManager"], path: "Tests/SSHConfigManagerTests"),
    ]
)
