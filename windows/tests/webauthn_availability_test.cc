#include <windows.h>
#include <webauthn.h>

#include <cstdio>

int main() {
  // Availability only: no credential operations, prompt, settings or network API.
  const HMODULE module = LoadLibraryExW(
      L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!module) {
    const DWORD error = GetLastError();
    std::printf("status=module_unavailable win32_error=%lu "
                "api_version=0 platform_uv_available=-1\n",
                static_cast<unsigned long>(error));
    return 2;
  }
  const auto version = reinterpret_cast<decltype(&WebAuthNGetApiVersionNumber)>(
      GetProcAddress(module, "WebAuthNGetApiVersionNumber"));
  const auto query = reinterpret_cast<
      decltype(&WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable)>(
      GetProcAddress(module,
                     "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable"));
  if (!version || !query) {
    std::printf("status=exports_unavailable version_export=%u uv_export=%u "
                "api_version=0 platform_uv_available=-1\n",
                static_cast<unsigned>(version != nullptr),
                static_cast<unsigned>(query != nullptr));
    FreeLibrary(module);
    return 2;
  }
  const DWORD api_version = version();
  if (api_version == 0) {
    std::printf("status=version_unavailable api_version=0 "
                "platform_uv_available=-1\n");
    FreeLibrary(module);
    return 2;
  }
  BOOL available = FALSE;
  const HRESULT status = query(&available);
  FreeLibrary(module);
  std::printf("status=%s api_version=%lu platform_uv_hresult=0x%08lx "
              "platform_uv_available=%d\n",
              SUCCEEDED(status) ? "queried" : "query_failed",
              static_cast<unsigned long>(api_version),
              static_cast<unsigned long>(status),
              SUCCEEDED(status) ? static_cast<int>(available != FALSE) : -1);
  return SUCCEEDED(status) ? 0 : 1;
}
