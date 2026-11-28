// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "DiscoLume",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "DiscoLume", targets: ["DiscoLume"])],
    targets: [
        .target(name: "DiskCore", path: "Sources/Core"),
        .executableTarget(name: "DiscoLume", dependencies: ["DiskCore"], path: "Sources/App"),
        .testTarget(name: "DiskCoreTests", dependencies: ["DiskCore"], path: "Tests")
    ]
)
