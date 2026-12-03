import CAvenCrypto
import Foundation
import LocalAuthentication
import Security
import XCTest

@testable import AvenCryptoMac

final class HardwareContextTests: XCTestCase {
  private var root: URL!
  private var journal: OpaquePointer!
  private var store: MacHardwareKeyStore!

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    let path = Array(root.appendingPathComponent("journal.sqlite").path.utf8)
    let code = path.withUnsafeBufferPointer {
      aven_crypto_journal_open($0.baseAddress, $0.count, &journal)
    }
    XCTAssertEqual(code, 0)
    let opened = try XCTUnwrap(journal)
    store = MacHardwareKeyStore(vault: UUID(), journal: opened)
  }

  override func tearDownWithError() throws {
    store = nil
    if let journal { aven_crypto_journal_free(journal) }
    journal = nil
    if let root { try FileManager.default.removeItem(at: root) }
  }

  func testDevicePolicyDoesNotRequestAuthenticationContext() throws {
    var calls = 0
    store.makeAuthenticationContext = { calls += 1; return nil }
    XCTAssertNil(try store.authenticationContext(1))
    XCTAssertEqual(calls, 0)
  }

  func testMissingFactoryAndCancelledGenerationRemainDistinct() {
    XCTAssertThrowsError(try store.authenticationContext(2)) {
      XCTAssertEqual(hardwareCallbackCode($0), 5)
    }
    store.makeAuthenticationContext = { nil }
    XCTAssertThrowsError(try store.authenticationContext(2)) {
      XCTAssertEqual(hardwareCallbackCode($0), 4)
    }
  }

  func testEachProtectedOperationObtainsAFreshContextWithoutReuse() throws {
    var calls = 0
    store.makeAuthenticationContext = {
      calls += 1
      let context = LAContext()
      context.localizedReason = "Test vault access"
      context.interactionNotAllowed = true
      context.touchIDAuthenticationAllowableReuseDuration = 30
      return context
    }
    let first = try XCTUnwrap(store.authenticationContext(2))
    first.invalidate()
    let second = try XCTUnwrap(store.authenticationContext(3))
    defer { second.invalidate() }
    XCTAssertEqual(calls, 2)
    XCTAssertFalse(first === second)
    XCTAssertFalse(second.interactionNotAllowed)
    XCTAssertEqual(second.touchIDAuthenticationAllowableReuseDuration, 0)
    XCTAssertEqual(second.localizedReason, "Test vault access")
  }

  func testAuthenticationFailureLockoutCancellationAndUnavailabilityAreTyped() {
    let cases: [(LAError.Code, UInt32)] = [
      (.authenticationFailed, 12), (.biometryLockout, 22),
      (.userCancel, 4), (.appCancel, 4), (.systemCancel, 4), (.userFallback, 4),
      (.biometryNotAvailable, 5), (.biometryNotEnrolled, 5),
    ]
    for (failure, expected) in cases {
      XCTAssertEqual(hardwareCallbackCode(NSError(
        domain: LAError.errorDomain, code: failure.rawValue)), expected)
    }
    XCTAssertEqual(hardwareCallbackCode(NSError(
      domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))), 12)
    XCTAssertEqual(hardwareCallbackCode(CancellationError()), 4)
  }
}
