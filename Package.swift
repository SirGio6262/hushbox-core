// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "HushboxCore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "HushboxCore", targets: ["HushboxCore"]),
        .executable(name: "hbx-decrypt", targets: ["hbx-decrypt"]),
    ],
    targets: [
        .target(name: "HushboxCore"),
        .executableTarget(name: "hbx-decrypt", dependencies: ["HushboxCore"]),
        .testTarget(name: "HushboxCoreTests", dependencies: ["HushboxCore"]),
    ]
)
