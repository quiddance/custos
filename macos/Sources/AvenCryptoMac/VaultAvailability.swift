import Foundation

public enum VaultAuthenticationMode: UInt32, Sendable {
  case presenceWithPassword = 1
  case presenceOnly = 2
  case passwordOnly = 3
}
public struct VaultAvailability: Sendable {
  public let mode: VaultAuthenticationMode
  public let presencePolicy: UInt32
  public let passwordEnabled: Bool
  public let presenceEnabled: Bool
  public let fallbackRequired: Bool
  public let passwordWait: UInt64
  public let presenceWait: UInt64
  public var prefersDevice: Bool { presenceEnabled && !fallbackRequired }
  public var hasPasswordFallback: Bool { mode == .presenceWithPassword }
  public var deviceMode: Bool { mode != .passwordOnly }
}
public struct VaultCooldownError: LocalizedError {
  public let seconds: UInt64
  public var errorDescription: String? {
    seconds <= 1 ? "Try again in a second." : "Try again in \(seconds) seconds."
  }
}
