#ifndef AVEN_CRYPTO_WINDOWS_CLIENT_H_
#define AVEN_CRYPTO_WINDOWS_CLIENT_H_

#include "aven_crypto.h"

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <thread>

// C ABI opaque handles and borrowed callback contexts use the SDK's allocator
// and explicit lifetime contract. Keep this header independent of host pointer
// wrappers; Clang hosts may enforce raw-pointer fields using this annotation.
#if defined(__clang__)
#define AVEN_CRYPTO_ABI_POINTER __attribute__((annotate("raw_ptr_exclusion")))
#else
#define AVEN_CRYPTO_ABI_POINTER
#endif

namespace aven::crypto::windows {

// Owns only an SDK allocation. Access remains borrowed until Reset/destruction.
class Buffer {
 public:
  Buffer();
  ~Buffer();
  Buffer(const Buffer&) = delete;
  Buffer& operator=(const Buffer&) = delete;
  std::span<const uint8_t> bytes() const;
  void Reset();

 private:
  friend class Client;
  AvenBuffer value_{};
};

struct BackendCallbacks {
  // Borrowed; must outlive Client, including its synchronous release callback.
  AVEN_CRYPTO_ABI_POINTER void* context = nullptr;
  AvenBackendCall backend = nullptr;
  AvenKeyCall key_store = nullptr;
  // SDK-only preparation custody; Client supplies its own identity token.
  uint32_t (*admit)(void*, const uint8_t*, const void*, bool adopt) = nullptr;
};

struct HardwareCallbacks {
  // Borrowed; key custody must outlive Client and all synchronous callbacks.
  AVEN_CRYPTO_ABI_POINTER void* context = nullptr;
  AvenHardwareKeyCall key = nullptr;
};

// Binding only: this does not implement a native encrypted-storage backend.
// Construct, call and destroy on one worker thread. No callbacks may delete it.
// Destruction releases handles, never declares sealing or deletes recovery
// data.
class Client {
 public:
  explicit Client(BackendCallbacks backend, HardwareCallbacks hardware = {});
  ~Client();
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  static uint32_t Available();
  static uint32_t ValidateSecret(std::string_view exact_utf8_secret);
  uint32_t OpenJournal(std::string_view absolute_utf8_path);
  // Acquires native custody before opening SQLite or enrolling hardware keys.
  uint32_t OpenHardwareJournal(std::span<const uint8_t, 16> id,
                               std::string_view absolute_utf8_path);
  uint32_t PrepareHardware(std::span<const uint8_t, 16> id,
                           const AvenHardwareRequest& request,
                           std::string_view exact_utf8_secret);
  uint32_t HardwareCommand(const AvenHardwareRequest& request,
                           std::string_view exact_utf8_secret,
                           std::span<const uint8_t> auxiliary,
                           Buffer& out);
  uint32_t HardwareAvailability(uint64_t now_seconds,
                                AvenHardwareAvailability& out);
  uint32_t RestoreHardware(std::span<const uint8_t, 16> id,
                           std::span<const uint8_t> kit,
                           const AvenHardwareRequest& request,
                           std::string_view exact_utf8_secret);
  // Unauthenticated UI hint; UINT32_MAX means invalid/unavailable.
  uint32_t AuthenticationPolicy() const;
  // 0 portable/legacy, 1 hardware-bound, UINT32_MAX invalid/unavailable.
  uint32_t UsesHardwareAuthentication() const;
  uint32_t Prepare(std::span<const uint8_t, 16> id,
                   uint32_t policy,
                   std::string_view exact_utf8_secret);
  uint32_t ExportPrepared(Buffer& kit, Buffer& id);
  uint32_t Create(std::span<const uint8_t> saved_kit);
  uint32_t DiscardPrepared();
  uint32_t Load(std::span<const uint8_t, 16> id);
  uint32_t Restore(std::span<const uint8_t, 16> id,
                   std::span<const uint8_t> kit,
                   std::string_view exact_utf8_password);
  uint32_t Command(uint32_t command,
                   std::string_view exact_utf8_secret,
                   std::span<const uint8_t> auxiliary,
                   Buffer& out);
  uint32_t status() const;

 private:
  uint32_t Enter();
  void Leave();
  bool InCallback() const;
  static uint32_t Read(void*, uint32_t, uint8_t*, size_t, size_t*);
  static uint32_t CAS(void*, const uint8_t*, size_t, const uint8_t*, size_t);
  static uint32_t Backend(void*,
                          uint32_t,
                          const uint8_t*,
                          const uint8_t*,
                          size_t,
                          const uint8_t*,
                          size_t,
                          uint8_t*,
                          size_t,
                          size_t*);
  static uint32_t Key(void*, uint32_t, const uint8_t*, uint8_t*);
  static uint32_t HardwareKey(void*,
                              uint32_t,
                              uint32_t,
                              const uint8_t*,
                              uint8_t*);
  static uint32_t RetryRead(void*, const uint8_t*, uint8_t*, size_t, size_t*);
  static uint32_t RetryCAS(void*,
                           const uint8_t*,
                           const uint8_t*,
                           size_t,
                           const uint8_t*,
                           size_t);
  uint32_t Admit(const uint8_t* id, bool adopt);
  bool HardwareReady() const;

  const std::thread::id thread_;
  const BackendCallbacks backend_;
  const HardwareCallbacks hardware_;
  AvenCallbacks callbacks_{};
  AvenHardwareCallbacks hardware_callbacks_{};
  std::array<uint8_t, 16> hardware_id_{};
  bool hardware_admitted_ = false;
  bool adoption_pending_ = false;
  AVEN_CRYPTO_ABI_POINTER AvenPrepared* prepared_ = nullptr;
  AVEN_CRYPTO_ABI_POINTER AvenVault* vault_ = nullptr;
  AVEN_CRYPTO_ABI_POINTER AvenJournal* journal_ = nullptr;
  bool active_ = false;
};

// Convert canonical textual UUID bytes, never a native GUID struct layout.
bool ParseVaultId(std::string_view canonical, std::array<uint8_t, 16>& out);

}  // namespace aven::crypto::windows

#undef AVEN_CRYPTO_ABI_POINTER
#endif
