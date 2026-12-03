#include <cstddef>
#include <cstdint>

// Standalone opaque declarations avoid redeclaring SDK imports as DLL exports.
struct AvenPrepared;
struct AvenVault;
struct AvenBuffer;
struct AvenCallbacks;
struct AvenJournal;
constexpr uint32_t AVEN_UNAVAILABLE = 5;

// Compile only into the isolated loader fixture directory, never a product DLL.
#define STUB(name, args)                                \
  extern "C" __declspec(dllexport) uint32_t name args { \
    return AVEN_UNAVAILABLE;                            \
  }
extern "C" __declspec(dllexport) uint32_t aven_crypto_abi_version() {
  return 1;
}
extern "C" __declspec(dllexport) uint32_t aven_crypto_has_sqlite() {
  return 1;
}
STUB(aven_crypto_prepare_for_id,
     (const uint8_t*,
      uint32_t,
      const uint8_t*,
      size_t,
      const AvenCallbacks*,
      AvenPrepared**))
STUB(aven_crypto_validate_application_secret, (const uint8_t*, size_t))
STUB(aven_crypto_prepared_export, (AvenPrepared*, AvenBuffer*, AvenBuffer*))
STUB(aven_crypto_create,
     (AvenPrepared*, const uint8_t*, size_t, const AvenCallbacks*, AvenVault**))
STUB(aven_crypto_load, (const uint8_t*, const AvenCallbacks*, AvenVault**))
STUB(aven_crypto_restore,
     (const uint8_t*,
      const uint8_t*,
      size_t,
      const uint8_t*,
      size_t,
      const AvenCallbacks*,
      AvenVault**))
STUB(aven_crypto_command,
     (AvenVault*,
      uint32_t,
      const uint8_t*,
      size_t,
      const uint8_t*,
      size_t,
      AvenBuffer*))
STUB(aven_crypto_status, (const AvenVault*))
STUB(aven_crypto_authentication_policy, (const AvenVault*))
STUB(aven_crypto_uses_hardware_authentication, (const AvenVault*))
STUB(aven_crypto_journal_open, (const uint8_t*, size_t, AvenJournal**))
STUB(aven_crypto_journal_read, (AvenJournal*, uint32_t, AvenBuffer*))
STUB(aven_crypto_journal_cas,
     (AvenJournal*, const uint8_t*, size_t, const uint8_t*, size_t))
extern "C" __declspec(dllexport) void aven_crypto_prepared_free(AvenPrepared*) {
}
extern "C" __declspec(dllexport) void aven_crypto_vault_free(AvenVault*) {}
extern "C" __declspec(dllexport) void aven_crypto_buffer_free(AvenBuffer*) {}
extern "C" __declspec(dllexport) void aven_crypto_journal_free(AvenJournal*) {}
#undef STUB
