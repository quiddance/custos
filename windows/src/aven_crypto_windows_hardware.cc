#include "aven_crypto_windows_hardware.h"
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincred.h>
#include <algorithm>
#include <bit>
#include <vector>

#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace aven::crypto::windows {
namespace {
struct Handle {
  NCRYPT_HANDLE value = 0;
  ~Handle() {
    if (value)
      NCryptFreeObject(value);
  }
};
struct Secret {
  std::array<uint8_t, 256> bytes{};
  ~Secret() { SecureZeroMemory(bytes.data(), bytes.size()); }
};
uint32_t Code(SECURITY_STATUS status) {
  if (!status)
    return 0;
  if (status == NTE_USER_CANCELLED)
    return 4;
  if (status == TPM_20_E_LOCKOUT || status == TPM_E_DEFEND_LOCK_RUNNING)
    return 22;
  // Missing hardware, policy failures and I/O are not incorrect passwords.
  return 5;
}
bool GetDword(NCRYPT_HANDLE handle, const wchar_t* property, DWORD& value) {
  DWORD count = 0;
  return NCryptGetProperty(handle, property, reinterpret_cast<PBYTE>(&value),
                           sizeof(value), &count, 0) == ERROR_SUCCESS &&
         count == sizeof(value);
}
uint32_t Provider(uint32_t protection, Handle& provider) {
  const wchar_t* name = protection == 1   ? MS_PLATFORM_CRYPTO_PROVIDER
                        : protection == 3 ? MS_NGC_KEY_STORAGE_PROVIDER
                                          : nullptr;
  if (!name)
    return 5;  // Windows Hello does not promise biometric-only authentication.
  const auto result = NCryptOpenStorageProvider(&provider.value, name, 0);
  if (result)
    return Code(result);
  DWORD flags = 0;
  if (!GetDword(provider.value, NCRYPT_IMPL_TYPE_PROPERTY, flags) ||
      !(flags & NCRYPT_IMPL_HARDWARE_FLAG) ||
      (flags & NCRYPT_IMPL_SOFTWARE_FLAG))
    return 5;
  return 0;
}
bool PrivatePolicy(NCRYPT_KEY_HANDLE key, uint32_t protection) {
  DWORD exports = 0;
  if (!GetDword(key, NCRYPT_EXPORT_POLICY_PROPERTY, exports) || exports != 0)
    return false;
  if (protection == 1)
    return true;
  DWORD size = 0;
  if (NCryptGetProperty(key, NCRYPT_UI_POLICY_PROPERTY, nullptr, 0, &size, 0) ||
      size < sizeof(NCRYPT_UI_POLICY) || size > 16384)
    return false;
  std::vector<uint8_t> bytes(size);
  if (NCryptGetProperty(key, NCRYPT_UI_POLICY_PROPERTY, bytes.data(), size,
                        &size, 0))
    return false;
  std::array<uint8_t, sizeof(NCRYPT_UI_POLICY)> encoded{};
  std::ranges::copy(std::span(bytes).first<sizeof(NCRYPT_UI_POLICY)>(),
                    encoded.begin());
  const auto policy = std::bit_cast<NCRYPT_UI_POLICY>(encoded);
  return policy.dwVersion == 1 &&
         (policy.dwFlags & NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG);
}
}  // namespace
HardwareKeys::HardwareKeys(std::array<uint8_t, 16> vault, HWND window)
    : vault_(vault), window_(window) {}
uint8_t HardwareKeys::Capabilities() {
  Handle device, presence;
  uint8_t result = Provider(1, device) == 0 ? 1 : 0;
  if (Provider(3, presence) == 0)
    result |= 4;
  return result;
}
std::wstring HardwareKeys::Name(std::span<const uint8_t, 16> id,
                                uint32_t protection) const {
  static constexpr std::array<wchar_t, 16> hex{
      L'0', L'1', L'2', L'3', L'4', L'5', L'6', L'7',
      L'8', L'9', L'a', L'b', L'c', L'd', L'e', L'f'};
  std::wstring result = L"AvenCrypto.Hardware.v2.";
  for (uint8_t b : vault_) {
    result += hex[b >> 4];
    result += hex[b & 15];
  }
  result += L'.';
  for (uint8_t b : id) {
    result += hex[b >> 4];
    result += hex[b & 15];
  }
  result += protection == 1 ? L".device" : L".presence";
  return result;
}
uint32_t HardwareKeys::Store(std::span<const uint8_t, 16> id,
                             uint32_t protection,
                             std::span<const uint8_t, 32> secret) {
  Handle provider, key;
  if (auto code = Provider(protection, provider))
    return code;
  auto name = Name(id, protection);
  // No overwrite flag: interrupted enrollment leaves an orphan, never a reused
  // ID.
  if (auto status = NCryptCreatePersistedKey(
          provider.value, &key.value, BCRYPT_RSA_ALGORITHM, name.c_str(), 0, 0))
    return Code(status);
  DWORD bits = 2048, usage = NCRYPT_ALLOW_DECRYPT_FLAG, exports = 0;
  if (NCryptSetProperty(key.value, NCRYPT_LENGTH_PROPERTY,
                        reinterpret_cast<PBYTE>(&bits), sizeof(bits), 0) ||
      NCryptSetProperty(key.value, NCRYPT_KEY_USAGE_PROPERTY,
                        reinterpret_cast<PBYTE>(&usage), sizeof(usage), 0) ||
      NCryptSetProperty(key.value, NCRYPT_EXPORT_POLICY_PROPERTY,
                        reinterpret_cast<PBYTE>(&exports), sizeof(exports), 0))
    return 5;
  if (protection == 3) {
    NCRYPT_UI_POLICY policy{};
    policy.dwVersion = 1;
    policy.dwFlags = NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG;
    policy.pszFriendlyName = L"Encrypted vault";
    if (NCryptSetProperty(key.value, NCRYPT_UI_POLICY_PROPERTY,
                          reinterpret_cast<PBYTE>(&policy), sizeof(policy), 0))
      return 5;
  }
  if (window_ &&
      NCryptSetProperty(key.value, NCRYPT_WINDOW_HANDLE_PROPERTY,
                        reinterpret_cast<PBYTE>(&window_), sizeof(window_), 0))
    return 5;
  if (auto status = NCryptFinalizeKey(key.value,
                                      protection == 1 ? NCRYPT_SILENT_FLAG : 0))
    return Code(status);
  if (!PrivatePolicy(key.value, protection))
    return 5;
  // Native custody v2 uses standard OAEP's empty label; v1 names are not read.
  BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
  std::array<uint8_t, 256> encrypted{};
  DWORD count = 0;
  if (auto status = NCryptEncrypt(
          key.value, const_cast<PBYTE>(secret.data()), 32, &padding, encrypted.data(),
          static_cast<DWORD>(encrypted.size()), &count, NCRYPT_PAD_OAEP_FLAG))
    return Code(status);
  if (count != encrypted.size())
    return 5;
  PCREDENTIALW prior = nullptr;
  if (CredReadW(name.c_str(), CRED_TYPE_GENERIC, 0, &prior)) {
    CredFree(prior);
    return 6;
  }
  if (GetLastError() != ERROR_NOT_FOUND)
    return 5;
  CREDENTIALW credential{};
  credential.Type = CRED_TYPE_GENERIC;
  credential.TargetName = name.data();
  credential.CredentialBlob = encrypted.data();
  credential.CredentialBlobSize = count;
  credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
  return CredWriteW(&credential, 0) ? 0 : 5;
}
uint32_t HardwareKeys::Load(std::span<const uint8_t, 16> id,
                            uint32_t protection,
                            std::span<uint8_t, 32> output) {
  Handle provider, key;
  if (auto code = Provider(protection, provider))
    return code;
  auto name = Name(id, protection);
  if (auto status = NCryptOpenKey(provider.value, &key.value, name.c_str(), 0,
                                  NCRYPT_SILENT_FLAG))
    return Code(status);
  if (!PrivatePolicy(key.value, protection))
    return 5;
  if (window_ &&
      NCryptSetProperty(key.value, NCRYPT_WINDOW_HANDLE_PROPERTY,
                        reinterpret_cast<PBYTE>(&window_), sizeof(window_), 0))
    return 5;
  PCREDENTIALW saved = nullptr;
  if (!CredReadW(name.c_str(), CRED_TYPE_GENERIC, 0, &saved))
    return 5;
  std::array<uint8_t, 256> encrypted{};
  const bool valid =
      saved->CredentialBlobSize == encrypted.size() && saved->CredentialBlob;
  if (valid) {
    // SAFETY: CredReadW owns this allocation; the branch above validates its
    // nonnull buffer and exact 256-byte length before constructing the view.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
    const std::span<const uint8_t, 256> blob(saved->CredentialBlob, 256);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
    std::ranges::copy(blob, encrypted.begin());
  }
  CredFree(saved);
  if (!valid)
    return 10;
  // Native custody v2 uses standard OAEP's empty label; v1 names are not read.
  BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
  Secret secret;
  DWORD size = 0;
  const auto silent = NCryptDecrypt(
      key.value, encrypted.data(), static_cast<DWORD>(encrypted.size()),
      &padding, secret.bytes.data(), static_cast<DWORD>(secret.bytes.size()),
      &size, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
  if (protection == 3) {
    // A cached/unprotected key must never count as a fresh OS authentication.
    // Use documented APIs only; unsupported Hello policy is unavailable.
    SecureZeroMemory(secret.bytes.data(), secret.bytes.size());
    if (silent != NTE_SILENT_CONTEXT)
      return silent ? Code(silent) : 5;
    const auto status = NCryptDecrypt(
        key.value, encrypted.data(), static_cast<DWORD>(encrypted.size()),
        &padding, secret.bytes.data(), static_cast<DWORD>(secret.bytes.size()),
        &size, NCRYPT_PAD_OAEP_FLAG);
    if (status)
      return Code(status);
  } else if (silent)
    return Code(silent);
  if (size != 32)
    return 10;
  std::ranges::copy(std::span(secret.bytes).first<32>(), output.begin());
  return 0;
}
HardwareCallbacks HardwareKeys::callbacks() {
  return {this, Key};
}
uint32_t HardwareKeys::Key(void* raw,
                           uint32_t operation,
                           uint32_t protection,
                           const uint8_t* id,
                           uint8_t* key) {
  if (!raw || !id || !key)
    return 10;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  try {
#endif
    auto& self = *static_cast<HardwareKeys*>(raw);
    if (operation == 3) {
      key[0] = Capabilities();
      return 0;
    }
    if (operation != 1 && operation != 2)
      return 10;
    // SAFETY: after the null checks above, HardwareKeyCall guarantees id[16]
    // and key[32] for load/store. Keep raw-pointer adaptation at this ABI edge.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
    const std::span<const uint8_t, 16> slot(id, 16);
    const std::span<uint8_t, 32> bytes(key, 32);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
    if (operation == 1)
      return self.Load(slot, protection, bytes);
    if (operation == 2)
      return self.Store(slot, protection, bytes);
    return 10;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  } catch (...) {
    return 1;
  }
#endif
}
}  // namespace aven::crypto::windows
