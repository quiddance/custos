#include <cstdint>
// Compile only in the owned loader-test directory, never over a product DLL.
extern "C" __declspec(dllexport) uint32_t aven_crypto_abi_version(void) {
  return 1;
}
extern "C" __declspec(dllexport) uint32_t aven_crypto_has_sqlite(void) {
  return 1;
}
