#include "custos_windows_hardware.h"

#include <array>
#include <cstdio>

int main() {
  using namespace custos::windows;
  // One v2 synthetic, single-use slot; preserve the failed v1 slot unchanged.
  const std::array<uint8_t, 16> vault{0x4e, 0x77, 0x92, 0x51, 0xb1, 0xe6,
                                      0x44, 0x2e, 0x91, 0xd2, 0x3c, 0xa4,
                                      0x9d, 0x00, 0x7a, 0x29};
  const std::array<uint8_t, 16> slot{0x9a, 0x4d, 0x10, 0x29, 0xc3, 0x51,
                                     0x49, 0x72, 0xb2, 0x08, 0x66, 0x45,
                                     0x8f, 0x31, 0xde, 0x71};
  std::array<uint8_t, 32> source{}, restored{};
  for (size_t index = 0; index < source.size(); ++index)
    source[index] = static_cast<uint8_t>(index + 1);
  HardwareKeys hardware(vault);
  const auto callbacks = hardware.callbacks();
  const auto stored =
      callbacks.key(callbacks.context, 2, 1, slot.data(), source.data());
  const auto loaded =
      stored == CUSTOS_OK
          ? callbacks.key(callbacks.context, 1, 1, slot.data(), restored.data())
          : CUSTOS_STATE_ERROR;
  const bool match =
      stored == CUSTOS_OK && loaded == CUSTOS_OK && source == restored;
  SecureZeroMemory(restored.data(), restored.size());
  auto missing_slot = slot;
  missing_slot.back() = 0x72;
  std::array<uint8_t, 32> missing_output{};
  const auto missing = callbacks.key(
      callbacks.context, 1, 1, missing_slot.data(), missing_output.data());
  const bool unchanged = missing_output == std::array<uint8_t, 32>{};
  const auto reread =
      stored == CUSTOS_OK
          ? callbacks.key(callbacks.context, 1, 1, slot.data(), restored.data())
          : CUSTOS_STATE_ERROR;
  const bool reread_match = reread == CUSTOS_OK && source == restored;
  SecureZeroMemory(source.data(), source.size());
  SecureZeroMemory(restored.data(), restored.size());
  SecureZeroMemory(missing_output.data(), missing_output.size());
  std::printf(
      "device_store=%u device_load=%u match=%u missing_load=%u "
      "missing_output_unchanged=%u reread=%u reread_match=%u\n",
      static_cast<unsigned>(stored), static_cast<unsigned>(loaded),
      static_cast<unsigned>(match), static_cast<unsigned>(missing),
      static_cast<unsigned>(unchanged), static_cast<unsigned>(reread),
      static_cast<unsigned>(reread_match));
  return match && missing != CUSTOS_OK && unchanged && reread_match ? 0 : 1;
}
