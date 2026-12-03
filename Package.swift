// swift-tools-version: 6.0
import Foundation
import PackageDescription

let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let package = Package(
  name: "AvenCrypto", platforms: [.macOS(.v14)],
  products: [.library(name: "AvenCryptoMac", targets: ["AvenCryptoMac"])],
  targets: [
    .systemLibrary(name: "CAvenCrypto", path: "include"),
    .target(
      name: "AvenCryptoMac", dependencies: ["CAvenCrypto"], path: "macos/Sources/AvenCryptoMac",
      linkerSettings: [
        .unsafeFlags([
          "-Xlinker", root.appendingPathComponent("target/release/libaven_crypto.a").path,
        ]), .linkedLibrary("iconv"),
      ]),
    .testTarget(
      name: "AvenCryptoMacTests", dependencies: ["AvenCryptoMac"],
      path: "macos/Tests/AvenCryptoMacTests"),
  ], swiftLanguageModes: [.v5])
