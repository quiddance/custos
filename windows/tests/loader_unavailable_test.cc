#include <cassert>
#include "custos_windows_client.h"
#if defined(NDEBUG)
#error The loader fixture requires active assertions.
#endif
#if !defined(_WIN32)
#error Run the missing/subset DLL loader fixture on Windows.
#endif
int main() {
  using namespace custos::windows;
  assert(Client::Available() == CUSTOS_UNAVAILABLE);
  Buffer empty;
  Client client({});
  assert(client.OpenJournal(
             "C:\\never-created-by-aven-loader-test\\metadata.sqlite") ==
         CUSTOS_UNAVAILABLE);
  assert(client.status() == UINT32_MAX);
}
