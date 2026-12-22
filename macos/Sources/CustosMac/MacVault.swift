import CCustos
import Foundation
import LocalAuthentication

public struct PortablePasswordError: LocalizedError {
  public var errorDescription: String? { "Use at least 12 characters, not just numbers." }
}

public struct CustosError: LocalizedError {
  public let code: UInt32
  public var errorDescription: String? {
    switch code {
    case 3: return "The encrypted vault is busy. Its files were preserved."
    case 4: return "Authentication was cancelled."
    case 5: return "Hardware-backed key access is unavailable on this Mac."
    case 12: return "Authentication failed. Try your password or Mac authentication again."
    case 20: return "Wait before trying to unlock again."
    case 21: return "Use your vault password or passcode to unlock."
    case 22: return "Mac authentication is locked. Use your password fallback or recovery key."
    case 23: return "Unlock history is unavailable. Use your saved recovery key."
    case 13: return "Use at least 8 characters, or 6 to 12 digits."
    case 17: return "Save and verify the recovery key before creating this vault."
    default:
      return
        "Encrypted storage could not complete the operation (\(code)). Its files were preserved."
    }
  }
}

private final class BackendReply {
  let done = DispatchSemaphore(value: 0)
  var result: Result<Data, Error>?
}

private final class VaultCallbacks {
  let id: UUID
  let storage: URL
  let backend: APFSBackend
  var hardware: MacHardwareKeyStore?
  var journal: OpaquePointer?

  init(id: UUID, storage: URL, mount: URL, guardian: URL) {
    self.id = id
    self.storage = storage
    backend = APFSBackend(id: id, root: storage, mountpoint: mount, helper: guardian)
  }
  func initialise() throws {
    guard journal == nil else { return }
    try APFSBackend.privateDirectory(storage)
    let path = Data(storage.appendingPathComponent("metadata.sqlite").path.utf8)
    try path.withUnsafeBytes { bytes in
      try check(
        custos_journal_open(
          bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &journal))
    }
    guard let journal else { throw VaultError.unavailable }
    hardware = MacHardwareKeyStore(vault: id, journal: journal)
  }
  // SDK callbacks run synchronously on the private Dispatch queue. APFS actor
  // operations keep their existing async isolation and execute off that queue.
  func backendCall(_ operation: UInt32, record: Data, key: Data?) throws -> Data {
    let reply = BackendReply()
    let backend = backend
    Task.detached {
      do {
        if operation == 1 {
          try await backend.acquire()
          reply.result = .success(Data())
        } else if operation == 9 {
          await backend.release()
          reply.result = .success(Data())
        } else {
          reply.result = .success(try await backend.operation(operation, record: record, key: key))
        }
      } catch { reply.result = .failure(error) }
      reply.done.signal()
    }
    reply.done.wait()
    guard let result = reply.result else { throw VaultError.unavailable }
    return try result.get()
  }
  var callbacks: CustosCallbacks {
    CustosCallbacks(
      abi_version: 1, context: Unmanaged.passUnretained(self).toOpaque(),
      journal_read: { raw, previous, out, capacity, written in
        guard let raw, let written else { return 10 }
        written.pointee = 0
        let owner = Unmanaged<VaultCallbacks>.fromOpaque(raw).takeUnretainedValue()
        var buffer = CustosBuffer(data: nil, len: 0)
        let code = custos_journal_read(owner.journal, previous, &buffer)
        defer { custos_buffer_free(&buffer) }
        guard code == 0 else { return code }
        guard buffer.len <= capacity, buffer.len == 0 || (out != nil && buffer.data != nil) else {
          return 10
        }
        if let out, let data = buffer.data { out.update(from: data, count: buffer.len) }
        written.pointee = buffer.len
        return 0
      },
      journal_cas: { raw, expected, length, replacement, count in
        guard let raw else { return 10 }
        let owner = Unmanaged<VaultCallbacks>.fromOpaque(raw).takeUnretainedValue()
        return custos_journal_cas(owner.journal, expected, length, replacement, count)
      },
      backend: { raw, operation, id, record, length, key, keyLength, out, capacity, written in
        guard let raw, let id, let written, length <= 16384, keyLength == 0 || keyLength == 32,
          length == 0 || record != nil, keyLength == 0 || key != nil
        else { return 10 }
        written.pointee = 0
        let owner = Unmanaged<VaultCallbacks>.fromOpaque(raw).takeUnretainedValue()
        guard Data(bytes: id, count: 16) == owner.id.rawVaultBytes else { return 18 }
        do {
          let bytes = record.map { Data(bytes: $0, count: length) } ?? Data()
          var material = key.map { Data(bytes: $0, count: keyLength) }
          defer { if material != nil { material!.resetBytes(in: 0..<material!.count) } }
          let result = try owner.backendCall(operation, record: bytes, key: material)
          guard result.count <= capacity, result.isEmpty || out != nil else { return 10 }
          result.withUnsafeBytes { data in
            if let out, let base = data.bindMemory(to: UInt8.self).baseAddress {
              out.update(from: base, count: data.count)
            }
          }
          written.pointee = result.count
          return 0
        } catch { return callbackCode(error) }
      },
      key_store: nil)
  }
}

/// All SDK handles, callbacks, keychain context and destruction are queue-confined.
public final class MacVault: @unchecked Sendable {
  private let queue = DispatchQueue(label: "app.quiddance.custos.vault", qos: .userInitiated)
  private let queueKey = DispatchSpecificKey<Bool>()
  private let owner: VaultCallbacks
  private var handle: OpaquePointer?
  private var prepared: OpaquePointer?

  /// Immutable enrollment choice. Existing vaults must match the recorded route.
  private let portablePassword: Bool

  public init(id: UUID, storage: URL, mount: URL, guardian: URL, portablePassword: Bool = false) {
    self.portablePassword = portablePassword
    owner = VaultCallbacks(id: id, storage: storage, mount: mount, guardian: guardian)
    queue.setSpecific(key: queueKey, value: true)
  }
  deinit {
    let cleanup = { [owner, handle, prepared] in
      custos_prepared_free(prepared)
      custos_vault_free(handle)
      custos_journal_free(owner.journal)
    }
    if DispatchQueue.getSpecific(key: queueKey) == true {
      cleanup()
    } else {
      queue.sync(execute: cleanup)
    }
  }
  public static func acceptsPortablePassword(_ secret: String) -> Bool {
    var data = Data(secret.utf8)
    defer { data.resetBytes(in: 0..<data.count) }
    return data.withUnsafeBytes { bytes in
      custos_validate_portable_password(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count) == 0
    }
  }
  public static func acceptsSecret(_ secret: String) -> Bool {
    guard secret.count >= 8 || secret.utf8.allSatisfy({ (48...57).contains($0) }) else {
      return false
    }
    let data = Data(secret.utf8)
    return data.withUnsafeBytes { bytes in
      custos_validate_application_secret(
        bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count) == 0
    }
  }
  public static var supportsHardwareBinding: Bool { MacHardwareKeyStore.capabilities & 1 != 0 }
  public static var supportsDeviceAuthentication: Bool { MacHardwareKeyStore.capabilities & 6 != 0 }

  public func prepare(
    secret: String?, passwordFallback: String? = nil,
    authentication: (() -> LAContext?)? = nil
  ) async throws -> Data {
    try await perform {
      guard self.handle == nil, self.prepared == nil else { throw VaultError.busy }
      if self.portablePassword {
        guard let secret, passwordFallback == nil else { throw VaultError.unavailable }
        guard Self.acceptsPortablePassword(secret) else { throw PortablePasswordError() }
      }
      try self.owner.initialise()
      var current = CustosBuffer(data: nil, len: 0)
      let existing = custos_journal_read(self.owner.journal, 0, &current)
      defer { custos_buffer_free(&current) }
      guard existing == 2 else { throw CustosError(code: existing == 0 ? 6 : existing) }
      var request = Self.request(
        operation: 0, secret: secret,
        mode: Self.mode(secret: secret, fallback: passwordFallback))
      var password = Data((secret ?? passwordFallback ?? "").utf8)
      defer { password.resetBytes(in: 0..<password.count) }
      let id = self.owner.id.rawVaultBytes
      try id.withUnsafeBytes { id in
        try password.withUnsafeBytes { bytes in
          try self.withHardware(authentication) { hardware in
            if self.portablePassword {
              try check(custos_prepare_portable(
                id.bindMemory(to: UInt8.self).baseAddress,
                bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &hardware, &self.prepared))
              return
            }
            try check(
              custos_prepare_hardware(
                id.bindMemory(to: UInt8.self).baseAddress,
                &request, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &hardware,
                &self.prepared))
          }
        }
      }
      var kit = CustosBuffer(data: nil, len: 0)
      var returnedID = CustosBuffer(data: nil, len: 0)
      defer {
        custos_buffer_free(&kit)
        custos_buffer_free(&returnedID)
      }
      try check(custos_prepared_export(self.prepared, &kit, &returnedID))
      return try copyBuffer(kit)
    }
  }
  public func create(savedRecovery: Data) async throws {
    try await perform {
      try self.owner.initialise()
      var callbacks = self.owner.callbacks
      try savedRecovery.withUnsafeBytes { bytes in
        try check(
          custos_create(
            self.prepared, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &callbacks,
            &self.handle))
      }
      custos_prepared_free(self.prepared)
      self.prepared = nil
    }
  }
  public func unlock(secret: String?, authentication: (() -> LAContext?)? = nil) async throws
    -> VaultMount
  {
    try await perform {
      try self.load()
      if self.portablePassword && custos_status(self.handle) == 0 {
        _ = try self.passwordCommand(1, secret: secret)
      }
      // Hardware vaults can reconcile and open with one reservation.
      let operation: UInt32 = custos_status(self.handle) == 0 ? 9 : 2
      let path = try self.portablePassword
        ? self.passwordCommand(2, secret: secret)
        : self.hardwareCommand(operation, secret: secret, authentication: authentication)
      let backend = self.owner.backend
      let mount = try waitForNative { try await backend.mounted() }
      guard let expected = String(data: path, encoding: .utf8), expected == mount.directory.path
      else {
        throw VaultError.invalidData
      }
      return mount
    }
  }
  public func authenticate(secret: String?, authentication: (() -> LAContext?)? = nil) async throws
  {
    try await perform {
      if self.portablePassword {
        _ = try self.passwordCommand(13, secret: secret)
      } else {
        _ = try self.hardwareCommand(3, secret: secret, authentication: authentication)
      }
    }
  }
  public func sealIfOpen() async throws {
    try await perform {
      if custos_status(self.handle) == 2 { _ = try self.command(3) }
      if custos_status(self.handle) == 3 { _ = try self.command(4) }
    }
  }
  public func beginLock() async throws { try await perform { _ = try self.command(3) } }
  public func finishLock() async throws { try await perform { _ = try self.command(4) } }
  public func storageIsSealed() async throws -> Bool {
    try await perform {
      let backend = self.owner.backend
      return try waitForNative { await backend.isSealed() }
    }
  }
  /// Release the coordinator and closed journal only after a fresh normal seal.
  public func closeSealed() async throws {
    try await perform {
      guard self.prepared == nil, custos_status(self.handle) == 1 else {
        throw VaultError.busy
      }
      let backend = self.owner.backend
      guard try waitForNative({ await backend.isSealed() }) else { throw VaultError.busy }
      custos_vault_free(self.handle)
      self.handle = nil
      custos_journal_free(self.owner.journal)
      self.owner.journal = nil
    }
  }
  public func copyContents(to destination: URL) async throws {
    try await perform {
      guard custos_status(self.handle) == 2 else { throw CustosError(code: 16) }
      let backend = self.owner.backend
      _ = try waitForNative {
        try await backend.copyContents(to: destination)
        return Data()
      }
    }
  }
  public func prepareRetirement() async throws -> VaultRetirement {
    try await perform {
      guard custos_status(self.handle) == 1 else { throw CustosError(code: 16) }
      let backend = self.owner.backend
      return try waitForNative { try await backend.prepareRetirement() }
    }
  }
  public static func retire(_ proof: VaultRetirement) async throws {
    let backend = APFSBackend(
      id: proof.vault, root: proof.storage, mountpoint: proof.storage,
      helper: proof.storage.appendingPathComponent("unused"))
    try await backend.acquire(retiring: true)
    do {
      try await backend.retire(proof)
      await backend.release()
    } catch {
      await backend.release()
      throw error
    }
  }
  /// Presentation only until a credential has authenticated the envelope.
  public func availability() async throws -> VaultAvailability {
    try await perform {
      let temporary = self.handle == nil
      try self.load()
      defer {
        if temporary {
          custos_vault_free(self.handle)
          self.handle = nil
        }
      }
      return try self.readAvailability()
    }
  }
  public func changeAuthentication(
    current: String?, replacement: String?, passwordFallback: String? = nil,
    authentication: (() -> LAContext?)? = nil
  ) async throws {
    try await perform {
      try self.load()
      guard custos_status(self.handle) == 0 || custos_status(self.handle) == 1 else {
        throw VaultError.busy
      }
      defer {
        custos_vault_free(self.handle)
        self.handle = nil
      }
      if self.portablePassword {
        guard let replacement, passwordFallback == nil else { throw VaultError.unavailable }
        guard Self.acceptsPortablePassword(replacement) else { throw PortablePasswordError() }
        if custos_status(self.handle) == 0 {
          _ = try self.passwordCommand(1, secret: current)
        }
        _ = try self.passwordCommand(5, secret: current, auxiliary: Data(replacement.utf8))
        return
      }
      if custos_status(self.handle) == 0 {
        _ = try self.hardwareCommand(1, secret: current, authentication: authentication)
      }
      _ = try self.hardwareCommand(
        5, secret: current,
        auxiliary: Data((replacement ?? passwordFallback ?? "").utf8),
        mode: Self.mode(secret: replacement, fallback: passwordFallback),
        authentication: authentication)
    }
  }
  /// Kit recovery preserves the enrollment mode. Portable recovery requires an intact journal.
  public func recover(kit: Data, replacement: String) async throws {
    try await perform {
      guard self.prepared == nil,
        self.handle == nil || custos_status(self.handle) == 0
          || custos_status(self.handle) == 1
      else { throw VaultError.busy }
      let existing = self.handle != nil
      defer {
        custos_vault_free(self.handle)
        self.handle = nil
      }
      try self.owner.initialise()
      let backend = self.owner.backend
      defer {
        _ = try? waitForNative {
          await backend.endRelocatedRecovery()
          return Data()
        }
      }
      if !existing {
        _ = try waitForNative {
          try await backend.allowRelocatedRecovery()
          return Data()
        }
      }
      if self.portablePassword {
        try self.load()
        guard Self.acceptsPortablePassword(replacement) else { throw PortablePasswordError() }
        _ = try self.passwordCommand(12, secret: replacement, auxiliary: kit)
        return
      }
      do {
        try self.load()
        _ = try self.hardwareCommand(6, secret: replacement, auxiliary: kit, mode: .passwordOnly)
      } catch let error as CustosError where error.code == 10 || error.code == 12 {
        // Repair bounded missing/MAC-damaged records only. Future metadata and unknown SQLite files stay intact.
        custos_vault_free(self.handle)
        self.handle = nil
        var callbacks = self.owner.callbacks
        var request = Self.request(operation: 0, secret: replacement, mode: .passwordOnly)
        var password = Data(replacement.utf8)
        defer { password.resetBytes(in: 0..<password.count) }
        try self.withHardware(nil) { hardware in
          try self.owner.id.rawVaultBytes.withUnsafeBytes { id in
            try kit.withUnsafeBytes { kit in
              try password.withUnsafeBytes { password in
                try check(
                  custos_restore_hardware(
                    id.bindMemory(to: UInt8.self).baseAddress,
                    kit.bindMemory(to: UInt8.self).baseAddress, kit.count, &request,
                    password.bindMemory(to: UInt8.self).baseAddress, password.count,
                    &callbacks, &hardware, &self.handle))
              }
            }
          }
        }
      }
    }
  }
  private static func mode(secret: String?, fallback: String?) -> VaultAuthenticationMode {
    secret != nil ? .passwordOnly : fallback != nil ? .presenceWithPassword : .presenceOnly
  }
  private static func request(
    operation: UInt32, secret: String?, mode: VaultAuthenticationMode = .passwordOnly
  )
    -> CustosHardwareRequest
  {
    CustosHardwareRequest(
      operation: operation, credential: secret == nil ? 2 : 1,
      mode: mode.rawValue, presence: MacHardwareKeyStore.capabilities & 4 != 0 ? 3 : 2,
      failures_before_fallback: 3, initial_delay_seconds: 1, maximum_delay_seconds: 300,
      now_seconds: UInt64(max(0, Date().timeIntervalSince1970.rounded(.down))))
  }
  private func withHardware<T>(
    _ authentication: (() -> LAContext?)?,
    _ action: (inout CustosHardwareCallbacks) throws -> T
  ) throws -> T {
    guard let keys = owner.hardware else { throw VaultError.unavailable }
    keys.makeAuthenticationContext = authentication
    defer { keys.makeAuthenticationContext = nil }
    var callbacks = keys.callbacks
    return try action(&callbacks)
  }
  private func readAvailability() throws -> VaultAvailability {
    try withHardware(nil) { callbacks in
      if portablePassword {
        var seconds: UInt64 = 0
        try check(custos_portable_wait(handle, &callbacks, Self.now, &seconds))
        return VaultAvailability(
          mode: .passwordOnly, presencePolicy: 0, passwordEnabled: true, presenceEnabled: false,
          fallbackRequired: false, passwordWait: seconds, presenceWait: 0)
      }
      var result = CustosHardwareAvailability()
      try check(
        custos_hardware_availability(
          handle, &callbacks,
          Self.request(operation: 0, secret: nil).now_seconds, &result))
      guard let mode = VaultAuthenticationMode(rawValue: result.mode) else {
        throw VaultError.invalidData
      }
      return VaultAvailability(
        mode: mode, presencePolicy: result.presence,
        passwordEnabled: result.password_enabled != 0,
        presenceEnabled: result.presence_enabled != 0,
        fallbackRequired: result.fallback_required != 0,
        passwordWait: result.password_retry_after_seconds,
        presenceWait: result.presence_retry_after_seconds)
    }
  }
  private static var now: UInt64 { UInt64(max(0, Date().timeIntervalSince1970.rounded(.down))) }

  private func passwordCommand(_ operation: UInt32, secret: String?, auxiliary: Data = Data()) throws -> Data {
    guard portablePassword, let secret else { throw VaultError.unavailable }
    var password = Data(secret.utf8)
    var extra = auxiliary
    var result = CustosBuffer(data: nil, len: 0)
    defer {
      password.resetBytes(in: 0..<password.count)
      extra.resetBytes(in: 0..<extra.count)
      custos_buffer_free(&result)
    }
    let code = try withHardware(nil) { callbacks in
      password.withUnsafeBytes { bytes in
        extra.withUnsafeBytes { extra in
          custos_portable_command(
            handle, &callbacks, Self.now, operation,
            bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
            extra.bindMemory(to: UInt8.self).baseAddress, extra.count, &result)
        }
      }
    }
    if code == 20 {
      throw VaultCooldownError(seconds: try readAvailability().passwordWait)
    }
    try check(code)
    return try copyBuffer(result)
  }
  private func hardwareCommand(
    _ operation: UInt32, secret: String?, auxiliary: Data = Data(),
    mode: VaultAuthenticationMode = .passwordOnly, authentication: (() -> LAContext?)? = nil
  ) throws -> Data {
    var request = Self.request(operation: operation, secret: secret, mode: mode)
    var password = Data((secret ?? "").utf8)
    var extra = auxiliary
    defer {
      password.resetBytes(in: 0..<password.count)
      extra.resetBytes(in: 0..<extra.count)
    }
    var result = CustosBuffer(data: nil, len: 0)
    defer { custos_buffer_free(&result) }
    let code = try withHardware(authentication) { callbacks in
      password.withUnsafeBytes { password in
        extra.withUnsafeBytes { extra in
          custos_hardware_command(
            handle, &callbacks, &request,
            password.bindMemory(to: UInt8.self).baseAddress, password.count,
            extra.bindMemory(to: UInt8.self).baseAddress, extra.count, &result)
        }
      }
    }
    if code == 20, let availability = try? readAvailability() {
      throw VaultCooldownError(
        seconds: secret == nil ? availability.presenceWait : availability.passwordWait)
    }
    try check(code)
    return try copyBuffer(result)
  }
  private func load() throws {
    guard handle == nil else { return }
    try owner.initialise()
    var callbacks = owner.callbacks
    try owner.id.rawVaultBytes.withUnsafeBytes { id in
      try check(custos_load(id.bindMemory(to: UInt8.self).baseAddress, &callbacks, &handle))
      guard custos_uses_hardware_authentication(handle) == (portablePassword ? 0 : 1) else {
        custos_vault_free(handle)
        handle = nil
        throw VaultError.unavailable
      }
    }
  }
  private func command(_ operation: UInt32, secret: String? = nil, auxiliary: Data = Data()) throws
    -> Data
  {
    var password = Data((secret ?? "").utf8)
    defer { password.resetBytes(in: 0..<password.count) }
    var extra = auxiliary
    defer { extra.resetBytes(in: 0..<extra.count) }
    var result = CustosBuffer(data: nil, len: 0)
    defer { custos_buffer_free(&result) }
    try password.withUnsafeBytes { bytes in
      try extra.withUnsafeBytes { extra in
        try check(
          custos_command(
            handle, operation, bytes.bindMemory(to: UInt8.self).baseAddress,
            bytes.count, extra.bindMemory(to: UInt8.self).baseAddress, extra.count, &result))
      }
    }
    return try copyBuffer(result)
  }
  private func perform<T>(_ body: @escaping () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
      queue.async { continuation.resume(with: Result(catching: body)) }
    }
  }
}
private func check(_ code: UInt32) throws { if code != 0 { throw CustosError(code: code) } }
private func callbackCode(_ error: Error) -> UInt32 {
  if error is CancellationError { return 4 }
  if let custos = error as? CustosError { return custos.code }
  if let error = error as? VaultError { if case .busy = error { return 3 } }
  return 1
}
private func copyBuffer(_ buffer: CustosBuffer) throws -> Data {
  guard buffer.len <= 32768, buffer.len == 0 || buffer.data != nil else {
    throw VaultError.invalidData
  }
  return buffer.data.map { Data(bytes: $0, count: buffer.len) } ?? Data()
}
extension UUID {
  fileprivate var rawVaultBytes: Data {
    var value = uuid
    return withUnsafeBytes(of: &value) { Data($0) }
  }
  fileprivate init(rawVaultBytes: Data) {
    precondition(rawVaultBytes.count == 16)
    self = rawVaultBytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
  }
}

private final class NativeValue<T> {
  let done = DispatchSemaphore(value: 0)
  var result: Result<T, Error>?
}
private func waitForNative<T>(_ action: @escaping () async throws -> T) throws -> T {
  let value = NativeValue<T>()
  Task.detached {
    do { value.result = .success(try await action()) } catch { value.result = .failure(error) }
    value.done.signal()
  }
  value.done.wait()
  guard let result = value.result else { throw VaultError.unavailable }
  return try result.get()
}
