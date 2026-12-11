// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CapgoCapacitorOAuth",
    platforms: [.iOS(.v16)],
    products: [
        .library(
            name: "CapgoCapacitorOAuth",
            targets: ["OAuthPlugin"])
    ],
    dependencies: [
        .package(url: "https://github.com/ionic-team/capacitor.git", from: "9.0.0")
    ],
    targets: [
        .target(
            name: "OAuthPlugin",
            dependencies: [
                .product(name: "Capacitor", package: "capacitor")
            ],
            path: "ios/Sources/OAuthPlugin"),
        .testTarget(
            name: "OAuthPluginTests",
            dependencies: ["OAuthPlugin"],
            path: "ios/Tests/OAuthPluginTests")
    ]
)
