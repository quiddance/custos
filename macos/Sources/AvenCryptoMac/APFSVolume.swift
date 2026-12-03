import CryptoKit
import Darwin
import Foundation
import Security

public enum VaultError: LocalizedError {
  case unavailable, unsafePath, invalidData, busy

  public var errorDescription: String? {
    switch self {
    case .unavailable: "Encrypted vault storage is unavailable. The vault remains locked."
    case .unsafePath: "The vault directory could not be verified. Its files were preserved."
    case .invalidData: "The encrypted vault could not be read. Its files were preserved."
    case .busy:
      "Access is revoked, but encrypted storage has not finished sealing. Its files were preserved."
    }
  }
}

// Process.waitUntilExit can strand a worker run loop after the child has exited.
final class GuardianExit {
  private let completed = DispatchGroup()
  init(_ process: Process) {
    completed.enter()
    process.terminationHandler = { [completed] _ in completed.leave() }
  }
  func wait(timeout: TimeInterval = 5) throws {
    guard completed.wait(timeout: .now() + timeout) == .success else { throw VaultError.busy }
  }
}

actor APFSVolume {
  let image: URL
  let directory: URL
  let filesystem: UInt64
  private let process: Process
  private let exited: GuardianExit
  private let control: FileHandle
  private let output: FileHandle
  private let helper: URL
  private var sealed = false
  private var closing: Task<Void, Error>?

  private init(
    image: URL, directory: URL, filesystem: UInt64, process: Process, control: FileHandle,
    output: FileHandle, exited: GuardianExit,
    helper: URL
  ) {
    self.image = image
    self.directory = directory
    self.filesystem = filesystem
    self.process = process
    self.control = control
    self.output = output
    self.exited = exited
    self.helper = helper
  }

  static func create(_ image: URL, key: Data, helper: URL) async throws {
    try await Task.detached(priority: .userInitiated) {
      let (process, input, output, exited) = try launch(
        helper, arguments: ["create", image.path], key: key)
      defer {
        try? input.close()
        try? output.close()
      }
      let result = try event(output)
      try exited.wait()
      guard result["phase"] as? String == "created", process.terminationStatus == 0 else {
        throw VaultError.unavailable
      }
    }.value
  }

  static func open(_ image: URL, directory: URL, key: Data, helper: URL) async throws -> APFSVolume
  {
    try await Task.detached(priority: .userInitiated) {
      let (process, input, output, exited) = try launch(
        helper, arguments: ["attach", image.path, directory.path, String(getpid())], key: key)
      do {
        let result = try event(output)
        guard result["phase"] as? String == "ready",
          let filesystem = result["filesystem"] as? NSNumber,
          filesystem.uint64Value != 0
        else { throw VaultError.unavailable }
        return APFSVolume(
          image: image, directory: directory, filesystem: filesystem.uint64Value,
          process: process, control: input, output: output, exited: exited, helper: helper)
      } catch {
        // EOF asks the guardian to seal; never kill a guardian that may own an attached image.
        try? input.close()
        try? output.close()
        throw error
      }
    }.value
  }

  func close() async throws {
    if sealed { return }
    if closing == nil {
      try? control.close()
      let output = output
      let process = process
      let exited = exited
      let helper = helper
      let image = image
      let directory = directory
      let filesystem = filesystem
      closing = Task.detached(priority: .userInitiated) {
        var child = process
        var exit = exited
        var channel = output
        if !process.isRunning {
          // The original guardian may have sealed before this worker started.
          if (try? Self.readNormalCompletion(output)) != nil {
            try exited.wait()
            guard process.terminationStatus == 0 else { throw VaultError.busy }
            return
          }
          let recovery = try Self.launch(
            helper,
            arguments: [
              "seal", image.path, directory.path,
              String(filesystem), String(getpid()),
            ], key: nil)
          child = recovery.0
          try? recovery.1.close()
          channel = recovery.2
          exit = recovery.3
        }
        defer { try? channel.close() }
        try Self.readNormalCompletion(channel)
        try exit.wait()
        guard child.terminationStatus == 0 else { throw VaultError.busy }
      }
    }
    do {
      try await closing?.value
      sealed = true
    } catch {
      closing = nil
      throw error
    }
  }

  static func readNormalCompletion(_ handle: FileHandle) throws {
    while true {
      let result = try event(handle)
      if hasNormalCompletion(result) { return }
      guard result["phase"] as? String == "busy" else { throw VaultError.busy }
    }
  }

  static func hasNormalCompletion(_ result: [String: Any]) -> Bool {
    result["phase"] as? String == "sealed" && result["completion"] as? String == "normal"
  }
  func hasExited() -> Bool { !process.isRunning }

  func isMounted() -> Bool {
    guard !sealed, process.isRunning else { return false }
    var info = stat()
    return lstat(directory.path, &info) == 0 && S_IFDIR == info.st_mode & S_IFMT
      && UInt64(bitPattern: Int64(info.st_dev)) == filesystem
  }

  func registration(ticket: UUID) throws -> VaultMount {
    guard isMounted() else { throw VaultError.unavailable }
    return VaultMount(
      directory: directory, filesystem: filesystem, guardian: process.processIdentifier,
      ticket: ticket)
  }

  private static func event(_ handle: FileHandle) throws -> [String: Any] {
    var line = Data()
    while let byte = try handle.read(upToCount: 1), !byte.isEmpty {
      if byte[0] == 10 {
        guard let value = try JSONSerialization.jsonObject(with: line) as? [String: Any] else {
          throw VaultError.invalidData
        }
        return value
      }
      guard line.count < 8192 else { throw VaultError.invalidData }
      line.append(byte)
    }
    throw VaultError.unavailable
  }

  private static func launch(_ helper: URL, arguments: [String], key: Data?) throws -> (
    Process, FileHandle, FileHandle, GuardianExit
  ) {
    guard key?.count == 32 || (key == nil && arguments.first == "seal"),
      helper.isFileURL, helper.resolvingSymlinksInPath().path == helper.standardizedFileURL.path
    else {
      throw VaultError.unavailable
    }
    let process = Process()
    let exited = GuardianExit(process)
    let input = Pipe()
    let output = Pipe()
    guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETFD, FD_CLOEXEC) == 0 else {
      throw VaultError.unavailable
    }
    process.executableURL = helper
    process.arguments = arguments
    process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"]
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    do { try verifyGuardian(process) } catch {
      process.terminate()
      try? input.fileHandleForWriting.close()
      throw error
    }
    // Only the verified running child receives the key, never its arguments or environment.
    if let key {
      var encoded = key.base64EncodedData()
      encoded.append(0)
      defer { encoded.resetBytes(in: 0..<encoded.count) }
      try input.fileHandleForWriting.write(contentsOf: encoded)
    }
    try? input.fileHandleForReading.close()
    try? output.fileHandleForWriting.close()
    return (process, input.fileHandleForWriting, output.fileHandleForReading, exited)
  }

  private static func verifyGuardian(_ process: Process) throws {
    var own: SecCode?
    var ownStatic: SecStaticCode?
    var signing: CFDictionary?
    guard SecCodeCopySelf([], &own) == errSecSuccess, let own,
      SecCodeCopyStaticCode(own, [], &ownStatic) == errSecSuccess, let ownStatic,
      SecCodeCopySigningInformation(
        ownStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &signing)
        == errSecSuccess,
      let certificates = (signing as? [String: Any])?[kSecCodeInfoCertificates as String]
        as? [SecCertificate],
      let certificate = certificates.first
    else { throw VaultError.unavailable }
    // Security requirements use the signing certificate's SHA-1 fingerprint.
    let hash = Insecure.SHA1.hash(data: SecCertificateCopyData(certificate) as Data)
      .map { String(format: "%02x", $0) }.joined()
    var requirement: SecRequirement?
    var guest: SecCode?
    guard
      SecRequirementCreateWithString(
        "certificate leaf = H\"\(hash)\"" as CFString, [], &requirement)
        == errSecSuccess,
      let requirement,
      SecCodeCopyGuestWithAttributes(
        nil, [kSecGuestAttributePid as String: process.processIdentifier] as CFDictionary,
        [], &guest) == errSecSuccess, let guest,
      SecCodeCheckValidity(guest, [], requirement) == errSecSuccess
    else { throw VaultError.unavailable }
  }
}
