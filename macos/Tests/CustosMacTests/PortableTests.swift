import Foundation
import XCTest
@testable import CustosMac

final class PortableTests: XCTestCase {
  func testPolicy() {
    for password in ["123456", "123456789012", "１２３４５６７８９０１２", "            ", "abcdefghijk",
                     String(repeating: "x", count: 1025)] {
      XCTAssertFalse(MacVault.acceptsPortablePassword(password))
    }
    XCTAssertTrue(MacVault.acceptsPortablePassword("abcd efgh ij"))
    XCTAssertTrue(MacVault.acceptsSecret("123456"))
  }

  func testExplicitPasswordPreparation() async throws {
    let root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
      .appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let id = UUID()
    let vault = MacVault(id: id, storage: root, mount: root.appendingPathComponent("mount"),
      guardian: root.appendingPathComponent("unused"), portablePassword: true)
    for (password, fallback) in [(nil as String?, nil as String?), ("123456", nil),
                                ("a strong fixture password", "secondary secret")] {
      do {
        _ = try await vault.prepare(secret: password, passwordFallback: fallback)
        XCTFail("Expected unsupported credentials to fail")
      } catch {}
    }
    let kit = try await vault.prepare(secret: "a strong fixture password")
    XCTAssertEqual(kit.count, 90)
    do {
      try await vault.create(savedRecovery: Data())
      XCTFail("Missing recovery confirmation")
    } catch {}
    XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("creation.json").path))
  }
}
