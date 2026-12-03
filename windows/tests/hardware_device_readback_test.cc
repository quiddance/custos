#include "aven_crypto_windows_hardware.h"

#include <array>
#include <cstdio>

int main() {
  using namespace aven::crypto::windows;
  // Read only the already-created synthetic slot; never store or delete a key.
  const std::array<uint8_t, 16> vault{0x4e, 0x77, 0x92, 0x51, 0xb1, 0xe6,
                                      0x44, 0x2e, 0x91, 0xd2, 0x3c, 0xa4,
                                      0x9d, 0x00, 0x7a, 0x29};
  const std::array<uint8_t, 16> slot{0x9a, 0x4d, 0x10, 0x29, 0xc3, 0x51,
                                     0x49, 0x72, 0xb2, 0x08, 0x66, 0x45,
                                     0x8f, 0x31, 0xde, 0x70};
  std::array<uint8_t, 32> source{}, restored{};
  for (size_t index = 0; index < source.size(); ++index)
    source[index] = static_cast<uint8_t>(index + 1);
  HardwareKeys hardware(vault);
  const auto callbacks = hardware.callbacks();
  const auto loaded =
      callbacks.key(callbacks.context, 1, 1, slot.data(), restored.data());
  const bool match = loaded == AVEN_OK && source == restored;
  SecureZeroMemory(source.data(), source.size());
  SecureZeroMemory(restored.data(), restored.size());
  std::printf("device_readback=%u match=%u\n", static_cast<unsigned>(loaded),
              static_cast<unsigned>(match));
  return match ? 0 : 1;
}
