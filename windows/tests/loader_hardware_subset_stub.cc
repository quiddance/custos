#include <cstddef>
#include <cstdint>

// Standalone opaque declarations avoid redeclaring SDK imports as DLL exports.
struct CustosPrepared;
struct CustosVault;
struct CustosBuffer;
struct CustosCallbacks;
struct CustosJournal;
constexpr uint32_t CUSTOS_UNAVAILABLE = 5;

// Compile only into the isolated loader fixture directory, never a product DLL.
#define STUB(name, args)                                \
  extern "C" __declspec(dllexport) uint32_t name args { \
    return CUSTOS_UNAVAILABLE;                            \
  }
extern "C" __declspec(dllexport) uint32_t custos_abi_version() {
  return 1;
}
extern "C" __declspec(dllexport) uint32_t custos_has_sqlite() {
  return 1;
}
STUB(custos_prepare_for_id,
     (const uint8_t*,
      uint32_t,
      const uint8_t*,
      size_t,
      const CustosCallbacks*,
      CustosPrepared**))
STUB(custos_validate_application_secret, (const uint8_t*, size_t))
STUB(custos_prepared_export, (CustosPrepared*, CustosBuffer*, CustosBuffer*))
STUB(custos_create,
     (CustosPrepared*, const uint8_t*, size_t, const CustosCallbacks*, CustosVault**))
STUB(custos_load, (const uint8_t*, const CustosCallbacks*, CustosVault**))
STUB(custos_restore,
     (const uint8_t*,
      const uint8_t*,
      size_t,
      const uint8_t*,
      size_t,
      const CustosCallbacks*,
      CustosVault**))
STUB(custos_command,
     (CustosVault*,
      uint32_t,
      const uint8_t*,
      size_t,
      const uint8_t*,
      size_t,
      CustosBuffer*))
STUB(custos_status, (const CustosVault*))
STUB(custos_authentication_policy, (const CustosVault*))
STUB(custos_uses_hardware_authentication, (const CustosVault*))
STUB(custos_journal_open, (const uint8_t*, size_t, CustosJournal**))
STUB(custos_journal_read, (CustosJournal*, uint32_t, CustosBuffer*))
STUB(custos_journal_cas,
     (CustosJournal*, const uint8_t*, size_t, const uint8_t*, size_t))
extern "C" __declspec(dllexport) void custos_prepared_free(CustosPrepared*) {
}
extern "C" __declspec(dllexport) void custos_vault_free(CustosVault*) {}
extern "C" __declspec(dllexport) void custos_buffer_free(CustosBuffer*) {}
extern "C" __declspec(dllexport) void custos_journal_free(CustosJournal*) {}
#undef STUB
