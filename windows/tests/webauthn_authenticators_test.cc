#include <windows.h>
#include <webauthn.h>
#include <strsafe.h>

#include <array>
#include <cstdio>
#include <span>
#include <string_view>

namespace {
constexpr size_t kMaximumProviders = 16;
constexpr size_t kMaximumIdBytes = 256;
constexpr size_t kMaximumNameUnits = 128;
struct Entry {
  std::span<const BYTE> id;
  std::wstring_view name;
  bool locked = false;
};
int PrintProviders(const WEBAUTHN_AUTHENTICATOR_DETAILS_LIST* list) {
  if (!list || list->cAuthenticatorDetails == 0) {
    std::printf("status=none_reported provider_count=0\n");
    return 2;
  }
  if (list->cAuthenticatorDetails > kMaximumProviders ||
      !list->ppAuthenticatorDetails) {
    std::printf("status=metadata_invalid field=provider_list\n");
    return 1;
  }
  // SAFETY: the successful Windows API result owns this count-sized pointer
  // array; the branch above bounds its count and verifies its pointer.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  const std::span providers(list->ppAuthenticatorDetails,
                            list->cAuthenticatorDetails);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
  std::array<Entry, kMaximumProviders> entries{};
  size_t count = 0;
  for (const auto* provider : providers) {
    if (!provider || provider->dwVersion != 1 ||
        !provider->pbAuthenticatorId || provider->cbAuthenticatorId == 0 ||
        provider->cbAuthenticatorId > kMaximumIdBytes ||
        !provider->pwszAuthenticatorName) {
      std::printf("status=metadata_invalid index=%zu field=provider\n", count);
      return 1;
    }
    size_t name_length = 0;
    if (FAILED(StringCchLengthW(provider->pwszAuthenticatorName,
                                kMaximumNameUnits + 1, &name_length))) {
      std::printf("status=metadata_invalid index=%zu field=name\n", count);
      return 1;
    }
    // SAFETY: Windows owns the ID allocation and a terminated display name.
    // Their nonnull pointers and bounded lengths were validated above.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
    entries[count] = {
        std::span<const BYTE>(provider->pbAuthenticatorId,
                               provider->cbAuthenticatorId),
        std::wstring_view(provider->pwszAuthenticatorName, name_length),
        provider->bLocked != FALSE};
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
    ++count;
  }
  std::printf("provider_count=%zu details_version=1\n", count);
  size_t index = 0;
  for (const auto& entry : std::span(entries).first(count)) {
    std::printf("provider_index=%zu id_hex=", index++);
    for (const auto byte : entry.id)
      std::printf("%02x", static_cast<unsigned>(byte));
    std::printf(" name=\"");
    for (const wchar_t unit : entry.name) {
      if (unit >= 0x20 && unit <= 0x7e && unit != L'"' && unit != L'\\')
        std::putchar(static_cast<int>(unit));
      else
        std::printf("\\u%04x", static_cast<unsigned>(unit));
    }
    std::printf("\" locked=%u\n", static_cast<unsigned>(entry.locked));
  }
  std::printf("status=queried hello_identity=unverified "
              "prf_and_hardware_capabilities=not_exposed\n");
  return 0;
}
int Probe(HMODULE module) {
  const auto version = reinterpret_cast<decltype(&WebAuthNGetApiVersionNumber)>(
      GetProcAddress(module, "WebAuthNGetApiVersionNumber"));
  const auto query = reinterpret_cast<decltype(&WebAuthNGetAuthenticatorList)>(
      GetProcAddress(module, "WebAuthNGetAuthenticatorList"));
  const auto release = reinterpret_cast<decltype(&WebAuthNFreeAuthenticatorList)>(
      GetProcAddress(module, "WebAuthNFreeAuthenticatorList"));
  if (!version || !query || !release) {
    std::printf("status=exports_unavailable\n");
    return 2;
  }
  const DWORD api_version = version();
  std::printf("api_version=%lu options_version=1\n",
              static_cast<unsigned long>(api_version));
  if (api_version < 9) {
    std::printf("status=api_unavailable minimum_api_version=9\n");
    return 2;
  }
  WEBAUTHN_AUTHENTICATOR_DETAILS_OPTIONS options{};
  options.dwVersion = 1;
  PWEBAUTHN_AUTHENTICATOR_DETAILS_LIST list = nullptr;
  const HRESULT result = query(&options, &list);
  std::printf("query_hresult=0x%08lx\n", static_cast<unsigned long>(result));
  int status = 1;
  if (result == S_OK) {
    status = PrintProviders(list);
  } else if (result == NTE_NOT_FOUND) {
    std::printf("status=none_reported provider_count=0\n");
    status = 2;
  } else {
    std::printf("status=query_failed\n");
  }
  if (list)
    release(list);
  return status;
}
}  // namespace

int main() {
  // Authenticator metadata only. No credential-list, key or ceremony API.
  const HMODULE module = LoadLibraryExW(
      L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!module) {
    std::printf("status=module_unavailable win32_error=%lu\n",
                static_cast<unsigned long>(GetLastError()));
    return 2;
  }
  const int result = Probe(module);
  FreeLibrary(module);
  return result;
}
