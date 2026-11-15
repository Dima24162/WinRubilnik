// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Rubilnik",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "RubilnikCore", targets: ["RubilnikCore"]),
        .executable(name: "rubilnik", targets: ["RubilnikCLI"]),
        .executable(name: "rubilnik-daemon", targets: ["RubilnikDaemon"]),
        .executable(name: "RubilnikApp", targets: ["RubilnikApp"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "RubilnikCore",
            dependencies: [],
            path: "Sources/RubilnikCore"
        ),
        .executableTarget(
            name: "RubilnikCLI",
            dependencies: ["RubilnikCore"],
            path: "Sources/RubilnikCLI"
        ),
        .executableTarget(
            name: "RubilnikDaemon",
            dependencies: ["RubilnikCore"],
            path: "Sources/RubilnikDaemon"
        ),
        .executableTarget(
            name: "RubilnikApp",
            dependencies: ["RubilnikCore"],
            path: "Sources/RubilnikApp"
        ),
        .testTarget(
            name: "RubilnikTests",
            dependencies: ["RubilnikCore"],
            path: "Tests/RubilnikTests"
        )
    ]
)
