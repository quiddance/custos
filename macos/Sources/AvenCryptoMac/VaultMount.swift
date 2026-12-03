import Foundation

public struct VaultMount: Sendable {
  public let directory: URL
  public let filesystem: UInt64
  public let guardian: Int32
  public let ticket: UUID
}

public struct VaultRetirement: Codable, Equatable, Sendable {
  public var version = 1
  public let vault: UUID
  public let storage: URL
  public let storageIdentity: [UInt64]
  public let imageIdentity: [UInt64]
  public let operation: [UInt8]
}
