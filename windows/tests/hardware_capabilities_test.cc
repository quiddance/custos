#include "aven_crypto_windows_hardware.h"

#include <cassert>
#include <cstdio>

#if defined(NDEBUG)
#error The capability fixture requires active assertions.
#endif
int main() {
  // Opens provider handles only: no key enrollment, prompt, journal or storage.
  const auto flags = aven::crypto::windows::HardwareKeys::Capabilities();
  assert((flags & ~5u) == 0);
  std::printf("hardware_capabilities=%u\n", static_cast<unsigned>(flags));
  return 0;
}
