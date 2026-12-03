#include <windows.h>

#include <ncrypt.h>

#include <cstdio>

#pragma comment(lib, "ncrypt.lib")

int main() {
  const wchar_t* names[] = {MS_PLATFORM_CRYPTO_PROVIDER,
                            MS_NGC_KEY_STORAGE_PROVIDER};
  const char* labels[] = {"platform", "passport"};
  for (size_t index = 0; index < 2; ++index) {
    NCRYPT_PROV_HANDLE provider = 0;
    const auto opened = NCryptOpenStorageProvider(&provider, names[index], 0);
    DWORD flags = 0, size = 0;
    const auto property =
        opened ? opened
               : NCryptGetProperty(provider, NCRYPT_IMPL_TYPE_PROPERTY,
                                   reinterpret_cast<PBYTE>(&flags),
                                   sizeof(flags), &size, 0);
    std::printf("provider=%s open=%08lx property=%08lx flags=%08lx size=%lu\n",
                labels[index], static_cast<unsigned long>(opened),
                static_cast<unsigned long>(property),
                static_cast<unsigned long>(flags),
                static_cast<unsigned long>(size));
    if (provider)
      NCryptFreeObject(provider);
  }
  return 0;
}
