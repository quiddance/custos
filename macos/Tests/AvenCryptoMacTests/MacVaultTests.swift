import Darwin
import Foundation
import XCTest

@testable import AvenCryptoMac

final class MacVaultTests: XCTestCase {
  func testNormalCompletionRemainsReadableAfterTheGuardianHasExited() throws {
    let process = Process()
    let exited = GuardianExit(process)
    let output = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/printf")
    process.arguments = [
      "%s\n", "{\"phase\":\"busy\"}", "{\"phase\":\"sealed\",\"completion\":\"normal\"}",
    ]
    process.standardOutput = output
    try process.run()
    try output.fileHandleForWriting.close()
    try exited.wait()
    XCTAssertFalse(process.isRunning)
    try APFSVolume.readNormalCompletion(output.fileHandleForReading)
    XCTAssertEqual(process.terminationStatus, 0)
    try output.fileHandleForReading.close()
  }

  func testGuardianExitCanBeObservedFromAnotherWorkerAfterFastTermination() async throws {
    for _ in 0..<12 {
      let pair = try await Task.detached {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        let exited = GuardianExit(process)
        try process.run()
        return (process, exited)
      }.value
      try await Task.detached {
        try pair.1.wait()
        XCTAssertEqual(pair.0.terminationStatus, 0)
        try pair.1.wait()
      }.value
    }
  }

  func testGuardianExitTimeoutDoesNotConsumeCompletion() throws {
    let process = Process()
    let exited = GuardianExit(process)
    process.executableURL = URL(fileURLWithPath: "/bin/sleep")
    process.arguments = ["0.1"]
    try process.run()
    XCTAssertThrowsError(try exited.wait(timeout: 0))
    try exited.wait()
    try exited.wait(timeout: 0)
    XCTAssertEqual(process.terminationStatus, 0)
  }

  func testGuardianCommandsObserveExitWithoutAWorkerRunLoop() async throws {
    try await Task.detached {
      for _ in 0..<3 {
        let result = try command(["info", "-plist"])
        XCTAssertEqual(result.0, 0)
        XCTAssertNotNil(
          try PropertyListSerialization.propertyList(from: result.1, format: nil)
            as? [String: Any])
      }
      XCTAssertThrowsError(try command(["attach"]))
    }.value
  }

  func testRelocationRequiresExplicitRecoveryAndDoesNotPublishBeforeKeyProof() async throws {
    let root = try fixture()
    defer { try? FileManager.default.removeItem(at: root) }
    let id = UUID()
    let operation = [UInt8](repeating: 2, count: 16)
    let container = "Container-" + UUID().uuidString
    let image = root.appendingPathComponent(container).appendingPathComponent("Data.sparsebundle")
    try FileManager.default.createDirectory(
      at: image, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    let intent = APFSBackend.CreationIntent(
      vault: id, operation: operation, container: container, identity: [1, 2])
    let receipt = APFSBackend.Receipt(
      vault: id, creation: operation, imageIdentity: [3, 4],
      container: container, containerIdentity: [1, 2], sealed: true, completion: operation)
    let original = try JSONEncoder().encode(receipt)
    try original.write(to: root.appendingPathComponent("resource.json"))
    try JSONEncoder().encode(intent).write(to: root.appendingPathComponent("creation.json"))
    let backend = APFSBackend(
      id: id, root: root, mountpoint: root.appendingPathComponent("mount"),
      helper: root.appendingPathComponent("unused"))
    do {
      try await backend.acquire()
      XCTFail("Ordinary access must refuse copied identities")
    } catch {}
    try await backend.allowRelocatedRecovery()
    try await backend.acquire()
    XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("resource.json")), original)
    let sealed = await backend.isSealed()
    XCTAssertFalse(sealed)
    await backend.release()
    await backend.endRelocatedRecovery()
    do {
      try await backend.acquire()
      XCTFail("A later ordinary acquisition must not inherit relocation permission")
    } catch {}
    try await backend.allowRelocatedRecovery()
    try await backend.acquire()
    await backend.release()
    await backend.endRelocatedRecovery()
  }

  func testUnmountedAttachmentAdmissionRequiresAWholeDeviceAndNoMounts() {
    let image: [[String: Any]] = [
      ["dev-entry": "/dev/disk9"], ["dev-entry": "/dev/disk9s1"],
    ]
    XCTAssertEqual(unmountedDisk(image), "/dev/disk9")
    XCTAssertNil(unmountedDisk(image + [["mount-point": "/foreign"]]))
    XCTAssertNil(unmountedDisk(image + [["mount-point": NSNull()]]))
    XCTAssertNil(unmountedDisk([["dev-entry": "/dev/disk9s1"]]))
    XCTAssertNil(unmountedDisk([["dev-entry": "/dev/not-a-disk"]]))
    XCTAssertNil(unmountedDisk([]))
  }

  func testOnlyNormalDetachCanBecomeACompletionProof() {
    XCTAssertTrue(APFSVolume.hasNormalCompletion(["phase": "sealed", "completion": "normal"]))
    for value in ["forced", "absent", "", "normal-but-uncertain"] {
      XCTAssertFalse(APFSVolume.hasNormalCompletion(["phase": "sealed", "completion": value]))
    }
    XCTAssertFalse(APFSVolume.hasNormalCompletion(["phase": "busy", "completion": "normal"]))
    XCTAssertFalse(APFSVolume.hasNormalCompletion(["phase": "sealed"]))
  }

  func testApplicationSecretValidationUsesTheSharedCore() {
    for value in ["123456", "123456789012", "test secret 🔐"] {
      XCTAssertTrue(MacVault.acceptsSecret(value))
    }
    for value in ["", "12345", "1234567890123", "short", String(repeating: "x", count: 1025)] {
      XCTAssertFalse(MacVault.acceptsSecret(value))
    }
  }

  func testFailedReceiptAdmissionReleasesLeaseAndDoesNotReadAFIFO() async throws {
    let root = try fixture()
    defer { try? FileManager.default.removeItem(at: root) }
    let receipt = root.appendingPathComponent("resource.json")
    XCTAssertEqual(mkfifo(receipt.path, 0o600), 0)
    let backend = APFSBackend(
      id: UUID(), root: root, mountpoint: root.appendingPathComponent("mount"),
      helper: root.appendingPathComponent("unused"))
    do {
      try await backend.acquire()
      XCTFail("A FIFO cannot be a receipt")
    } catch {}
    try FileManager.default.removeItem(at: receipt)
    try await backend.acquire()
    await backend.release()
  }

  func testALoadedSealedBooleanCannotSupplyFreshCompletion() async throws {
    let root = try fixture()
    defer { try? FileManager.default.removeItem(at: root) }
    let id = UUID()
    let operation = [UInt8](repeating: 3, count: 16)
    let container = "Container-" + UUID().uuidString
    let directory = root.appendingPathComponent(container)
    let image = directory.appendingPathComponent("Data.sparsebundle")
    try FileManager.default.createDirectory(
      at: image, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let receipt = APFSBackend.Receipt(
      vault: id, creation: operation, imageIdentity: try identity(image), container: container,
      containerIdentity: try identity(directory), sealed: true, completion: operation)
    try JSONEncoder().encode(receipt).write(to: root.appendingPathComponent("resource.json"))
    let backend = APFSBackend(
      id: id, root: root, mountpoint: root.appendingPathComponent("mount"),
      helper: root.appendingPathComponent("unused"))
    try await backend.acquire()
    let record = try JSONSerialization.data(withJSONObject: ["operation": operation])
    do {
      _ = try await backend.operation(4, record: record, key: nil)
      XCTFail("Historical receipt cannot seal")
    } catch {}
    let sealed = await backend.isSealed()
    XCTAssertFalse(sealed)
    await backend.release()
  }

  func testPreparationDoesNotCreateStorageWithoutRecoveryConfirmation() async throws {
    let root = try fixture()
    defer { try? FileManager.default.removeItem(at: root) }
    let sdk = MacVault(
      id: UUID(), storage: root, mount: root.appendingPathComponent("mount"),
      guardian: root.appendingPathComponent("unused"))
    do {
      var kit = try await sdk.prepare(secret: "123456", authentication: nil)
      defer { kit.resetBytes(in: 0..<kit.count) }
      XCTAssertEqual(kit.count, 90)
      do {
        try await sdk.create(savedRecovery: Data())
        XCTFail("A missing kit cannot create storage")
      } catch {}
    } catch let error as VaultCoreError {
      // Unsigned XCTest has no hardware-key entitlement; it must never create a portable fallback.
      XCTAssertEqual(error.code, 5)
    }
    let entries = try FileManager.default.contentsOfDirectory(atPath: root.path)
    XCTAssertFalse(entries.contains { $0.hasPrefix("Container-") })
  }
  func testVerifiedCopyPreservesBytesAndRefusesLinksAndOccupiedDestinations() throws {
    let root = try fixture()
    defer { try? FileManager.default.removeItem(at: root) }
    let source = root.appendingPathComponent("source")
    let target = root.appendingPathComponent("target")
    for directory in [source, target] {
      try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }
    try Data("synthetic file".utf8).write(to: source.appendingPathComponent("document"))
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o444], ofItemAtPath: source.appendingPathComponent("document").path)
    do { try VaultFileTransfer.copy(from: source, to: target) } catch {
      XCTAssertEqual(try VaultFileTransfer.manifest(source), try VaultFileTransfer.manifest(target))
      throw error
    }
    XCTAssertEqual(try VaultFileTransfer.manifest(source), try VaultFileTransfer.manifest(target))
    XCTAssertThrowsError(try VaultFileTransfer.copy(from: source, to: target))
    try FileManager.default.createSymbolicLink(
      at: source.appendingPathComponent("link"), withDestinationURL: root)
    XCTAssertThrowsError(try VaultFileTransfer.manifest(source))
  }
  func testUnownedAndHistoricalRetirementProofsCannotDeleteStorage() async throws {
    let root = try fixture()
    defer { try? FileManager.default.removeItem(at: root) }
    let id = UUID()
    let operation = [UInt8](repeating: 9, count: 16)
    let container = "Container-" + UUID().uuidString
    let directory = root.appendingPathComponent(container)
    let image = directory.appendingPathComponent("Data.sparsebundle")
    try FileManager.default.createDirectory(
      at: image, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let receipt = APFSBackend.Receipt(
      vault: id, creation: operation, imageIdentity: try identity(image),
      container: container, containerIdentity: try identity(directory), sealed: true,
      completion: operation)
    try JSONEncoder().encode(receipt).write(to: root.appendingPathComponent("resource.json"))
    let proof = VaultRetirement(
      vault: id, storage: root, storageIdentity: try identity(root),
      imageIdentity: try identity(image), operation: operation)
    let backend = APFSBackend(
      id: id, root: root, mountpoint: root.appendingPathComponent("mount"),
      helper: root.appendingPathComponent("unused"))
    try await backend.acquire()
    do {
      _ = try await backend.prepareRetirement()
      XCTFail("Loaded metadata is not fresh sealing proof")
    } catch {}
    do {
      try await backend.retire(proof)
      XCTFail("Missing retirement authorization cannot delete")
    } catch {}
    try JSONEncoder().encode(proof).write(to: root.appendingPathComponent("retirement.json"))
    var future = proof
    future.version = 2
    do {
      try await backend.retire(future)
      XCTFail("Unknown proof version cannot delete")
    } catch {}
    let stale = VaultRetirement(
      vault: id, storage: root, storageIdentity: try identity(root),
      imageIdentity: try identity(image), operation: [UInt8](repeating: 0, count: 16))
    do {
      try await backend.retire(stale)
      XCTFail("Another operation cannot delete")
    } catch {}
    XCTAssertTrue(FileManager.default.fileExists(atPath: image.path))
    await backend.release()
  }
  private func fixture() throws -> URL {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(
      "aven-crypto-test-" + UUID().uuidString)
    try FileManager.default.createDirectory(
      at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    return root
  }
}
