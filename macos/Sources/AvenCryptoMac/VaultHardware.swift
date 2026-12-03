import CAvenCrypto
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Secure Enclave-backed wrapping keys. The application supplies a
/// factory for fresh, unevaluated LAContexts with localizedReason. The private-key operation
/// prompts after the core reserves an attempt. Never pre-authenticate this route.
public final class MacHardwareKeyStore {
  let vault: UUID
  private let journal: OpaquePointer
  /// Called on the serialized worker for each protected key operation. Return a
  /// fresh, unevaluated context; nil means the application cancelled the request.
  /// The host can retain the active instance to invalidate it from its cancel UI.
  public var makeAuthenticationContext: (() -> LAContext?)?
  /// The borrowed SQLite journal must outlive this object and every callback.
  /// Call on the same serialized worker as the vault; do not reenter callbacks.
  public init(vault: UUID, journal: OpaquePointer) {
    self.vault = vault
    self.journal = journal
  }

  public static var capabilities: UInt8 {
    guard SecureEnclave.isAvailable else { return 0 }
    let context = LAContext()
    var flags: UInt8 = 1
    if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) { flags |= 2 }
    if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) { flags |= 4 }
    return flags
  }
  public var callbacks: AvenHardwareCallbacks {
    AvenHardwareCallbacks(abi_version: 1,
      context: Unmanaged.passUnretained(self).toOpaque(),
      key: { raw, operation, protection, id, key in
        guard let raw, let id, let key else { return 10 }
        let owner = Unmanaged<MacHardwareKeyStore>.fromOpaque(raw).takeUnretainedValue()
        if operation == 3 { key[0] = MacHardwareKeyStore.capabilities; return 0 }
        let slot = UUID(uuid: UnsafeRawPointer(id).loadUnaligned(as: uuid_t.self))
        do {
          switch operation {
          case 1:
            var bytes = try owner.load(slot, protection: protection)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            guard bytes.count == 32 else { return 10 }
            bytes.withUnsafeBytes { key.update(from: $0.bindMemory(to: UInt8.self).baseAddress!, count: 32) }
          case 2:
            var bytes = Data(bytes: key, count: 32)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            try owner.store(slot, protection: protection, secret: bytes)
          default: return 10
          }
          return 0
        } catch { return hardwareCallbackCode(error) }
      }, retry_read: { raw, epoch, out, capacity, written in
        guard let raw, let epoch, let written else { return 10 }
        written.pointee = 0
        let owner = Unmanaged<MacHardwareKeyStore>.fromOpaque(raw).takeUnretainedValue()
        var buffer = AvenBuffer(data: nil, len: 0)
        let code = aven_crypto_retry_read(owner.journal, epoch, &buffer)
        defer { aven_crypto_buffer_free(&buffer) }
        guard code == 0 else { return code }
        guard buffer.len <= capacity, let out, let bytes = buffer.data else { return 10 }
        out.update(from: bytes, count: buffer.len)
        written.pointee = buffer.len
        return 0
      }, retry_cas: { raw, epoch, old, oldLength, next, nextLength in
        guard let raw, let epoch else { return 10 }
        let owner = Unmanaged<MacHardwareKeyStore>.fromOpaque(raw).takeUnretainedValue()
        return aven_crypto_retry_cas(owner.journal, epoch, old, oldLength, next, nextLength)
      })
  }
  func authenticationContext(_ protection: UInt32) throws -> LAContext? {
    if protection == 1 { return nil }
    guard let make = makeAuthenticationContext else { throw VaultCoreError(code: 5) }
    guard let context = make() else { throw CancellationError() }
    context.interactionNotAllowed = false
    context.touchIDAuthenticationAllowableReuseDuration = 0
    return context
  }
  private struct Sealed: Codable {
    let version: UInt32
    let slot: UUID
    let protection: UInt32
    let privateKey: Data
    let peer: Data
    let ciphertext: Data
  }
  private func query(_ slot: UUID) -> [String: Any] {
    let noUI = LAContext()
    noUI.interactionNotAllowed = true
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "AvenCrypto.HardwareKeys.v1",
      kSecAttrAccount as String: vault.uuidString + ":" + slot.uuidString,
      kSecUseDataProtectionKeychain as String: true,
      kSecAttrSynchronizable as String: false,
      kSecUseAuthenticationContext as String: noUI,
    ]
  }
  private func flags(_ protection: UInt32) throws -> SecAccessControlCreateFlags {
    guard SecureEnclave.isAvailable else { throw VaultCoreError(code: 5) }
    switch protection {
    case 1: return [.privateKeyUsage]
    case 2: return [.privateKeyUsage, .biometryCurrentSet]
    case 3: return [.privateKeyUsage, .userPresence]
    default: throw VaultCoreError(code: 10)
    }
  }
  private func info(_ slot: UUID, _ protection: UInt32) -> Data {
    Data("aven-crypto/macos/hardware/v1/\(vault.uuidString)/\(slot.uuidString)/\(protection)".utf8)
  }
  func store(_ slot: UUID, protection: UInt32, secret: Data) throws {
    guard secret.count == 32 else { throw VaultCoreError(code: 10) }
    guard let access = SecAccessControlCreateWithFlags(nil,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly, try flags(protection), nil)
    else { throw VaultCoreError(code: 5) }
    let authentication = try authenticationContext(protection)
    defer { authentication?.invalidate() }
    let device = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      accessControl: access, authenticationContext: authentication)
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let shared = try ephemeral.sharedSecretFromKeyAgreement(with: device.publicKey)
    let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self,
      salt: Data(), sharedInfo: info(slot, protection), outputByteCount: 32)
    let ciphertext = try AES.GCM.seal(secret, using: key, authenticating: info(slot, protection))
    guard let combined = ciphertext.combined else { throw VaultCoreError(code: 5) }
    let sealed = Sealed(version: 1, slot: slot, protection: protection,
      privateKey: device.dataRepresentation, peer: ephemeral.publicKey.x963Representation,
      ciphertext: combined)
    var item = query(slot)
    item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    item[kSecValueData as String] = try JSONEncoder().encode(sealed)
    let status = SecItemAdd(item as CFDictionary, nil)
    guard status == errSecSuccess else { throw VaultCoreError(code: hardwareCode(status)) }
  }
  func load(_ slot: UUID, protection: UInt32) throws -> Data {
    _ = try flags(protection)
    var query = query(slot)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, let bytes = result as? Data, bytes.count <= 16384
    else { throw VaultCoreError(code: hardwareCode(status)) }
    let sealed = try JSONDecoder().decode(Sealed.self, from: bytes)
    guard sealed.version == 1, sealed.slot == slot, sealed.protection == protection,
      sealed.privateKey.count <= 4096, sealed.peer.count == 65, sealed.ciphertext.count == 60
    else { throw VaultCoreError(code: 10) }
    // Mode changes may touch two protected keys. Each operation gets a fresh
    // context, so invalidating the first cannot strand enrollment of the second.
    let authentication = try authenticationContext(protection)
    defer { authentication?.invalidate() }
    let device = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      dataRepresentation: sealed.privateKey, authenticationContext: authentication)
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: sealed.peer)
    let shared = try device.sharedSecretFromKeyAgreement(with: peer)
    let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self,
      salt: Data(), sharedInfo: info(slot, protection), outputByteCount: 32)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed.ciphertext),
      using: key, authenticating: info(slot, protection))
  }
}
private func hardwareCode(_ status: OSStatus) -> UInt32 {
  switch status {
  case errSecUserCanceled: return 4
  case errSecAuthFailed: return 12
  default: return 5
  }
}
func hardwareCallbackCode(_ error: Error) -> UInt32 {
  if let core = error as? VaultCoreError { return core.code }
  if error is CancellationError { return 4 }
  let value = error as NSError
  if value.domain == LAError.errorDomain {
    switch LAError.Code(rawValue: value.code) {
    case .authenticationFailed: return 12
    case .biometryLockout: return 22
    case .userCancel, .appCancel, .systemCancel, .userFallback: return 4
    default: return 5
    }
  }
  if value.domain == NSOSStatusErrorDomain { return hardwareCode(OSStatus(value.code)) }
  return 5
}
