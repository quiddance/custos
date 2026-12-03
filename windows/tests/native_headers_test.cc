#include <cassert>
#include "aven_crypto_windows_files.h"
#include "aven_crypto_windows_provider.h"
#if defined(NDEBUG)
#error The native header fixture requires active assertions.
#endif
int main() {
  using namespace aven::windows;
  assert(space_vault::CanonicalId("00112233-4455-6677-8899-aabbccddeeff"));
  assert(!space_vault::CanonicalId("00112233-4455-6677-8899-aabbccddeefg"));
  assert(vault_files::DecodeIdentity("1:2:3") ==
         vault_files::Identity({1, 2, 3}));
}
