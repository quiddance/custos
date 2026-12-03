// swift-tools-version: 6.0
import Foundation
import PackageDescription

let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let package = Package(
  name: "Custos", platforms: [.macOS(.v14)],
  products: [.library(name: "CustosMac", targets: ["CustosMac"])],
  targets: [
    .systemLibrary(name: "CCustos", path: "include"),
    .target(
      name: "CustosMac", dependencies: ["CCustos"], path: "macos/Sources/CustosMac",
      linkerSettings: [
        .unsafeFlags([
          "-Xlinker", root.appendingPathComponent("target/release/libcustos.a").path,
        ]), .linkedLibrary("iconv"),
      ]),
    .testTarget(
      name: "CustosMacTests", dependencies: ["CustosMac"],
      path: "macos/Tests/CustosMacTests"),
  ], swiftLanguageModes: [.v5])
