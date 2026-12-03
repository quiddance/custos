#include <cassert>
#include "aven_crypto_windows_client.h"
#if defined(NDEBUG)
#error The loader fixture requires active assertions.
#endif
#if !defined(_WIN32)
#error Run the missing/subset DLL loader fixture on Windows.
#endif
int main() {
  using namespace aven::crypto::windows;
  assert(Client::Available() == AVEN_UNAVAILABLE);
  Buffer empty;
  Client client({});
  assert(client.OpenJournal(
             "C:\\never-created-by-aven-loader-test\\metadata.sqlite") ==
         AVEN_UNAVAILABLE);
  assert(client.status() == UINT32_MAX);
}
