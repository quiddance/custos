#ifndef AVEN_CRYPTO_WINDOWS_NATIVE_H_
#define AVEN_CRYPTO_WINDOWS_NATIVE_H_

// The CNG/COM headers require Windows types before their declarations.
// clang-format off
#include <windows.h>
#include <bcrypt.h>
#include <objbase.h>
// clang-format on

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aven::windows {
struct SpaceSecret {
  SpaceSecret();
  ~SpaceSecret();
  SpaceSecret(const SpaceSecret&) = delete;
  SpaceSecret& operator=(const SpaceSecret&) = delete;
  std::string utf8;
};
inline SpaceSecret::SpaceSecret() = default;
inline SpaceSecret::~SpaceSecret() {
  if (!utf8.empty())
    SecureZeroMemory(utf8.data(), utf8.size());
}
struct StorageKey {
  StorageKey();
  ~StorageKey();
  StorageKey(const StorageKey&) = delete;
  StorageKey& operator=(const StorageKey&) = delete;
  std::array<uint8_t, 32> bytes{};
};
inline StorageKey::StorageKey() = default;
inline StorageKey::~StorageKey() {
  SecureZeroMemory(bytes.data(), bytes.size());
}
}  // namespace aven::windows

namespace aven::windows::space_vault {
// File/package integrity hashing only. Password/key policy belongs to the SDK.
struct NativeHashAlgorithm {
  NativeHashAlgorithm();
  ~NativeHashAlgorithm();
  NativeHashAlgorithm(const NativeHashAlgorithm&) = delete;
  NativeHashAlgorithm& operator=(const NativeHashAlgorithm&) = delete;
  BCRYPT_ALG_HANDLE value = nullptr;
};
inline NativeHashAlgorithm::NativeHashAlgorithm() = default;
inline NativeHashAlgorithm::~NativeHashAlgorithm() {
  if (value)
    BCryptCloseAlgorithmProvider(value, 0);
}
inline bool CanonicalId(std::string_view value) {
  if (value.size() != 36)
    return false;
  for (size_t index = 0; index < value.size(); ++index) {
    const auto ch = value[index];
    if (index == 8 || index == 13 || index == 18 || index == 23) {
      if (ch != '-')
        return false;
    } else if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                 (ch >= 'A' && ch <= 'F'))) {
      return false;
    }
  }
  return true;
}
}  // namespace aven::windows::space_vault
#endif
