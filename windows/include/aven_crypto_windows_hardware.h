#ifndef AVEN_CRYPTO_WINDOWS_HARDWARE_H_
#define AVEN_CRYPTO_WINDOWS_HARDWARE_H_
#include <windows.h>
#include <array>
#include <span>
#include <string>
#include "aven_crypto_windows_client.h"

namespace aven::crypto::windows {
// Keep this object alive past Client on the vault's serialized worker. Client
// supplies guarded retry storage through its admitted dynamic SDK module.
// TPM policy is mandatory; unsupported providers fail closed.
class HardwareKeys {
 public:
  HardwareKeys(std::array<uint8_t, 16> vault, HWND window = nullptr);
  HardwareCallbacks callbacks();
  // Update the borrowed prompt owner only on the same serialized worker.
  void SetWindow(HWND window) { window_ = window; }
  // Preliminary availability; enrollment still proves the actual key policy.
  static uint8_t Capabilities();

 private:
  static uint32_t Key(void*, uint32_t, uint32_t, const uint8_t*, uint8_t*);
  uint32_t Store(std::span<const uint8_t, 16>, uint32_t,
                 std::span<const uint8_t, 32>);
  uint32_t Load(std::span<const uint8_t, 16>, uint32_t, std::span<uint8_t, 32>);
  std::wstring Name(std::span<const uint8_t, 16>, uint32_t) const;
  const std::array<uint8_t, 16> vault_;
  HWND window_;
};
}  // namespace aven::crypto::windows
#endif
