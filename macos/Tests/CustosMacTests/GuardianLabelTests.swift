import XCTest

@testable import CustosMac

final class GuardianLabelTests: XCTestCase {
  func testCreationUsesOneVolumeArgument() throws {
    for name in ["Aven Vault", "Sample-2 Vault", String(repeating: "a", count: 32)] {
      let args = try creationArguments(volumeName: name, path: "test.sparsebundle")
      let index = try XCTUnwrap(args.firstIndex(of: "-volname"))
      XCTAssertEqual(args[index + 1], name)
      XCTAssertEqual(args.suffix(2), ["-stdinpass", "test.sparsebundle"])
    }
  }

  func testRejectsInvalidVolumeName() {
    for name in ["", "a/b", "-flag", "x ", "a\0b", "a\nb", String(repeating: "a", count: 33)] {
      XCTAssertThrowsError(try creationArguments(volumeName: name, path: "test.sparsebundle"))
    }
  }
}
