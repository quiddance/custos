#include "custos_windows_client.h"

#include <algorithm>
#include <exception>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace custos::windows {
namespace {
struct Functions {
  decltype(&custos_abi_version) abi_version = nullptr;
  decltype(&custos_has_sqlite) has_sqlite = nullptr;
  decltype(&custos_prepare_for_id) prepare_for_id = nullptr;
  decltype(&custos_validate_application_secret)
      validate_application_secret = nullptr;
  decltype(&custos_prepared_export) prepared_export = nullptr;
  decltype(&custos_create) create = nullptr;
  decltype(&custos_load) load = nullptr;
  decltype(&custos_restore) restore = nullptr;
  decltype(&custos_command) command = nullptr;
  decltype(&custos_status) status = nullptr;
  decltype(&custos_prepared_free) prepared_free = nullptr;
  decltype(&custos_vault_free) vault_free = nullptr;
  decltype(&custos_buffer_free) buffer_free = nullptr;
  decltype(&custos_journal_open) journal_open = nullptr;
  decltype(&custos_journal_read) journal_read = nullptr;
  decltype(&custos_journal_cas) journal_cas = nullptr;
  decltype(&custos_journal_free) journal_free = nullptr;
  decltype(&custos_prepare_hardware) prepare_hardware = nullptr;
  decltype(&custos_hardware_command) hardware_command = nullptr;
  decltype(&custos_hardware_availability) hardware_availability = nullptr;
  decltype(&custos_restore_hardware) restore_hardware = nullptr;
  decltype(&custos_retry_read) retry_read = nullptr;
  decltype(&custos_retry_cas) retry_cas = nullptr;
  decltype(&custos_authentication_policy) authentication_policy = nullptr;
  decltype(&custos_uses_hardware_authentication)
      uses_hardware_authentication = nullptr;
  bool complete = false;
};
const Functions& Api() {
  // Keep a successful module loaded for process lifetime: SDK buffers may
  // outlive a Client. Missing/invalid packages require a restart after repair.
  static const Functions functions = [] {
    Functions result;
#if defined(_WIN32)
    std::array<wchar_t, 32768> path{};
    const DWORD count = GetModuleFileNameW(nullptr, path.data(),
                                           static_cast<DWORD>(path.size()));
    if (!count || count >= path.size())
      return result;
    std::wstring location(path.data(), count);
    const auto separator = location.find_last_of(L"\\/");
    if (separator == location.npos)
      return result;
    location.resize(separator + 1);
    location += L"custos.dll";
    const HMODULE module = LoadLibraryExW(
        location.c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
      return result;
    result.abi_version = reinterpret_cast<decltype(result.abi_version)>(
        GetProcAddress(module, "custos_abi_version"));
    result.has_sqlite = reinterpret_cast<decltype(result.has_sqlite)>(
        GetProcAddress(module, "custos_has_sqlite"));
    result.prepare_for_id = reinterpret_cast<decltype(result.prepare_for_id)>(
        GetProcAddress(module, "custos_prepare_for_id"));
    result.validate_application_secret =
        reinterpret_cast<decltype(result.validate_application_secret)>(
            GetProcAddress(module, "custos_validate_application_secret"));
    result.prepared_export = reinterpret_cast<decltype(result.prepared_export)>(
        GetProcAddress(module, "custos_prepared_export"));
    result.create = reinterpret_cast<decltype(result.create)>(
        GetProcAddress(module, "custos_create"));
    result.load = reinterpret_cast<decltype(result.load)>(
        GetProcAddress(module, "custos_load"));
    result.restore = reinterpret_cast<decltype(result.restore)>(
        GetProcAddress(module, "custos_restore"));
    result.command = reinterpret_cast<decltype(result.command)>(
        GetProcAddress(module, "custos_command"));
    result.status = reinterpret_cast<decltype(result.status)>(
        GetProcAddress(module, "custos_status"));
    result.prepared_free = reinterpret_cast<decltype(result.prepared_free)>(
        GetProcAddress(module, "custos_prepared_free"));
    result.vault_free = reinterpret_cast<decltype(result.vault_free)>(
        GetProcAddress(module, "custos_vault_free"));
    result.buffer_free = reinterpret_cast<decltype(result.buffer_free)>(
        GetProcAddress(module, "custos_buffer_free"));
    result.journal_open = reinterpret_cast<decltype(result.journal_open)>(
        GetProcAddress(module, "custos_journal_open"));
    result.journal_read = reinterpret_cast<decltype(result.journal_read)>(
        GetProcAddress(module, "custos_journal_read"));
    result.journal_cas = reinterpret_cast<decltype(result.journal_cas)>(
        GetProcAddress(module, "custos_journal_cas"));
    result.journal_free = reinterpret_cast<decltype(result.journal_free)>(
        GetProcAddress(module, "custos_journal_free"));
    result.prepare_hardware =
        reinterpret_cast<decltype(result.prepare_hardware)>(
            GetProcAddress(module, "custos_prepare_hardware"));
    result.hardware_command =
        reinterpret_cast<decltype(result.hardware_command)>(
            GetProcAddress(module, "custos_hardware_command"));
    result.hardware_availability =
        reinterpret_cast<decltype(result.hardware_availability)>(
            GetProcAddress(module, "custos_hardware_availability"));
    result.restore_hardware =
        reinterpret_cast<decltype(result.restore_hardware)>(
            GetProcAddress(module, "custos_restore_hardware"));
    result.retry_read = reinterpret_cast<decltype(result.retry_read)>(
        GetProcAddress(module, "custos_retry_read"));
    result.retry_cas = reinterpret_cast<decltype(result.retry_cas)>(
        GetProcAddress(module, "custos_retry_cas"));
    result.authentication_policy =
        reinterpret_cast<decltype(result.authentication_policy)>(
            GetProcAddress(module, "custos_authentication_policy"));
    result.uses_hardware_authentication =
        reinterpret_cast<decltype(result.uses_hardware_authentication)>(
            GetProcAddress(module, "custos_uses_hardware_authentication"));
#else
    result.abi_version = &custos_abi_version;
    result.has_sqlite = &custos_has_sqlite;
    result.prepare_for_id = &custos_prepare_for_id;
    result.validate_application_secret =
        &custos_validate_application_secret;
    result.prepared_export = &custos_prepared_export;
    result.create = &custos_create;
    result.load = &custos_load;
    result.restore = &custos_restore;
    result.command = &custos_command;
    result.status = &custos_status;
    result.prepared_free = &custos_prepared_free;
    result.vault_free = &custos_vault_free;
    result.buffer_free = &custos_buffer_free;
    result.journal_open = &custos_journal_open;
    result.journal_read = &custos_journal_read;
    result.journal_cas = &custos_journal_cas;
    result.journal_free = &custos_journal_free;
    result.prepare_hardware = &custos_prepare_hardware;
    result.hardware_command = &custos_hardware_command;
    result.hardware_availability = &custos_hardware_availability;
    result.restore_hardware = &custos_restore_hardware;
    result.retry_read = &custos_retry_read;
    result.retry_cas = &custos_retry_cas;
    result.authentication_policy = &custos_authentication_policy;
    result.uses_hardware_authentication =
        &custos_uses_hardware_authentication;
#endif
    result.complete =
        result.abi_version && result.has_sqlite && result.prepare_for_id &&
        result.validate_application_secret && result.prepared_export &&
        result.create && result.load && result.restore && result.command &&
        result.status && result.prepared_free && result.vault_free &&
        result.buffer_free && result.journal_open && result.journal_read &&
        result.journal_cas && result.journal_free && result.prepare_hardware &&
        result.hardware_command && result.hardware_availability &&
        result.restore_hardware && result.retry_read && result.retry_cas &&
        result.authentication_policy && result.uses_hardware_authentication;
#if defined(_WIN32)
    if (!result.complete) {
      FreeLibrary(module);
      return Functions{};
    }
#endif
    return result;
  }();
  return functions;
}
const uint8_t* Bytes(std::string_view value) {
  return reinterpret_cast<const uint8_t*>(value.data());
}
}  // namespace

Buffer::Buffer() = default;
Buffer::~Buffer() {
  Reset();
}
std::span<const uint8_t> Buffer::bytes() const {
  return {value_.data, value_.len};
}
void Buffer::Reset() {
  if (value_.data || value_.len)
    Api().buffer_free(&value_);
}

Client::Client(BackendCallbacks backend, HardwareCallbacks hardware)
    : thread_(std::this_thread::get_id()),
      backend_(backend),
      hardware_(hardware) {
  callbacks_ = {1,    this,     &Read,
                &CAS, &Backend, backend.key_store ? &Key : nullptr};
  hardware_callbacks_ = {1, this, &HardwareKey, &RetryRead, &RetryCAS};
}
Client::~Client() {
  if (thread_ != std::this_thread::get_id() || active_)
    std::terminate();
  if (!prepared_ && !vault_ && !journal_)
    return;
  active_ = true;
  Api().vault_free(vault_);
  Api().prepared_free(prepared_);
  Api().journal_free(journal_);
}
uint32_t Client::Available() {
  return Api().complete && Api().abi_version() == 1 && Api().has_sqlite() == 1
             ? CUSTOS_OK
             : CUSTOS_UNAVAILABLE;
}
uint32_t Client::ValidateSecret(std::string_view secret) {
  return Available() == CUSTOS_OK
             ? Api().validate_application_secret(Bytes(secret), secret.size())
             : CUSTOS_UNAVAILABLE;
}
uint32_t Client::Enter() {
  if (thread_ != std::this_thread::get_id())
    return CUSTOS_STATE_ERROR;
  if (active_)
    return CUSTOS_BUSY;
  if (Available() != CUSTOS_OK || !backend_.backend)
    return CUSTOS_UNAVAILABLE;
  active_ = true;
  return CUSTOS_OK;
}
void Client::Leave() {
  active_ = false;
}
bool Client::InCallback() const {
  return thread_ == std::this_thread::get_id() && active_;
}
uint32_t Client::OpenJournal(std::string_view path) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  const auto result =
      journal_ || vault_ || hardware_admitted_
          ? CUSTOS_STATE_ERROR
          : Api().journal_open(Bytes(path), path.size(), &journal_);
  Leave();
  return result;
}
uint32_t Client::Admit(const uint8_t* id, bool adopt) {
  if (!InCallback() || !backend_.admit)
    return CUSTOS_STATE_ERROR;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  try {
#endif
    return backend_.admit(backend_.context, id, this, adopt);
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  } catch (...) {
    return CUSTOS_ADAPTER_ERROR;
  }
#endif
}
bool Client::HardwareReady() const {
  return hardware_admitted_ && journal_ && hardware_.key;
}
uint32_t Client::OpenHardwareJournal(std::span<const uint8_t, 16> id,
                                     std::string_view path) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  uint32_t result = CUSTOS_STATE_ERROR;
  if (!journal_ && !prepared_ && !vault_ && !hardware_admitted_) {
    result = !backend_.admit || !hardware_.key ? CUSTOS_UNAVAILABLE
                                               : Admit(id.data(), false);
    if (result == CUSTOS_OK) {
      std::ranges::copy(id, hardware_id_.begin());
      hardware_admitted_ = true;
      adoption_pending_ = true;
      // Failed opens keep custody until Client/journal and then Storage close.
      result = Api().journal_open(Bytes(path), path.size(), &journal_);
    }
  }
  Leave();
  return result;
}
uint32_t Client::PrepareHardware(std::span<const uint8_t, 16> id,
                                 const CustosHardwareRequest& request,
                                 std::string_view secret) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  uint32_t result = CUSTOS_STATE_ERROR;
  if (HardwareReady() && !prepared_ && !vault_ &&
      std::equal(id.begin(), id.end(), hardware_id_.begin())) {
    CustosBuffer existing{};
    result = Api().journal_read(journal_, 0, &existing);
    Api().buffer_free(&existing);
    if (result == CUSTOS_NOT_FOUND) {
      result = Api().prepare_hardware(id.data(), &request, Bytes(secret),
                                      secret.size(), &hardware_callbacks_,
                                      &prepared_);
    } else if (result == CUSTOS_OK) {
      result = CUSTOS_CONFLICT;
    }
  }
  Leave();
  return result;
}
uint32_t Client::HardwareCommand(const CustosHardwareRequest& request,
                                 std::string_view secret,
                                 std::span<const uint8_t> auxiliary,
                                 Buffer& out) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  out.Reset();
  const auto result =
      !HardwareReady() || !vault_
          ? CUSTOS_STATE_ERROR
          : Api().hardware_command(
                vault_, &hardware_callbacks_, &request, Bytes(secret),
                secret.size(), auxiliary.data(), auxiliary.size(), &out.value_);
  Leave();
  return result;
}
uint32_t Client::HardwareAvailability(uint64_t now,
                                      CustosHardwareAvailability& out) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  out = {};
  const auto result = !HardwareReady() || !vault_
                          ? CUSTOS_STATE_ERROR
                          : Api().hardware_availability(
                                vault_, &hardware_callbacks_, now, &out);
  Leave();
  return result;
}
uint32_t Client::RestoreHardware(std::span<const uint8_t, 16> id,
                                 std::span<const uint8_t> kit,
                                 const CustosHardwareRequest& request,
                                 std::string_view secret) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  const auto result =
      !HardwareReady() || prepared_ || vault_ ||
              !std::equal(id.begin(), id.end(), hardware_id_.begin())
          ? CUSTOS_STATE_ERROR
          : Api().restore_hardware(id.data(), kit.data(), kit.size(), &request,
                                   Bytes(secret), secret.size(), &callbacks_,
                                   &hardware_callbacks_, &vault_);
  Leave();
  return result;
}
uint32_t Client::AuthenticationPolicy() const {
  return thread_ == std::this_thread::get_id() && !active_ && vault_
             ? Api().authentication_policy(vault_)
             : UINT32_MAX;
}
uint32_t Client::UsesHardwareAuthentication() const {
  return thread_ == std::this_thread::get_id() && !active_ && vault_
             ? Api().uses_hardware_authentication(vault_)
             : UINT32_MAX;
}
uint32_t Client::Prepare(std::span<const uint8_t, 16> id,
                         uint32_t policy,
                         std::string_view secret) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  const auto result =
      prepared_ || vault_ || hardware_admitted_
          ? CUSTOS_STATE_ERROR
          : Api().prepare_for_id(id.data(), policy, Bytes(secret),
                                 secret.size(), &callbacks_, &prepared_);
  Leave();
  return result;
}
uint32_t Client::ExportPrepared(Buffer& kit, Buffer& id) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  uint32_t result = CUSTOS_STATE_ERROR;
  if (prepared_ && &kit != &id) {
    kit.Reset();
    id.Reset();
    result = Api().prepared_export(prepared_, &kit.value_, &id.value_);
  }
  Leave();
  return result;
}
uint32_t Client::Create(std::span<const uint8_t> saved) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  const auto result = !prepared_ || !journal_ || vault_
                          ? CUSTOS_STATE_ERROR
                          : Api().create(prepared_, saved.data(), saved.size(),
                                         &callbacks_, &vault_);
  Leave();
  return result;
}
uint32_t Client::DiscardPrepared() {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  Api().prepared_free(prepared_);
  prepared_ = nullptr;
  Leave();
  return CUSTOS_OK;
}
uint32_t Client::Load(std::span<const uint8_t, 16> id) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  const auto result =
      vault_ || prepared_ || !journal_ ||
              (hardware_admitted_ &&
               !std::equal(id.begin(), id.end(), hardware_id_.begin()))
          ? CUSTOS_STATE_ERROR
          : Api().load(id.data(), &callbacks_, &vault_);
  Leave();
  return result;
}
uint32_t Client::Restore(std::span<const uint8_t, 16> id,
                         std::span<const uint8_t> kit,
                         std::string_view password) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  const auto result =
      vault_ || prepared_ || !journal_ || hardware_admitted_
          ? CUSTOS_STATE_ERROR
          : Api().restore(id.data(), kit.data(), kit.size(), Bytes(password),
                          password.size(), &callbacks_, &vault_);
  Leave();
  return result;
}
uint32_t Client::Command(uint32_t command,
                         std::string_view secret,
                         std::span<const uint8_t> auxiliary,
                         Buffer& out) {
  const auto admitted = Enter();
  if (admitted != CUSTOS_OK)
    return admitted;
  out.Reset();
  const auto result =
      !vault_ ? CUSTOS_STATE_ERROR
              : Api().command(vault_, command, Bytes(secret), secret.size(),
                              auxiliary.data(), auxiliary.size(), &out.value_);
  Leave();
  return result;
}
uint32_t Client::status() const {
  return thread_ == std::this_thread::get_id() && !active_ && vault_
             ? Api().status(vault_)
             : UINT32_MAX;
}
uint32_t Client::Read(void* value,
                      uint32_t previous,
                      uint8_t* out,
                      size_t capacity,
                      size_t* written) {
  auto& self = *static_cast<Client*>(value);
  if (!self.InCallback() || !self.journal_ || !written)
    return CUSTOS_STATE_ERROR;
  *written = 0;
  CustosBuffer bytes{};
  auto result = Api().journal_read(self.journal_, previous, &bytes);
  if (result == CUSTOS_OK) {
    if (bytes.len > capacity || (bytes.len && (!bytes.data || !out))) {
      result = CUSTOS_INVALID;
    } else {
      if (bytes.len) {
        // SAFETY: the SDK owns the read buffer of bytes.len bytes. The branch
        // above checked both nonnull pointers and bytes.len <= capacity; the
        // C ABI caller supplies an output allocation of capacity bytes.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
        const std::span<const uint8_t> source(bytes.data, bytes.len);
        const std::span<uint8_t> destination(out, bytes.len);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
        std::ranges::copy(source, destination.begin());
      }
      *written = bytes.len;
    }
  }
  Api().buffer_free(&bytes);
  return result;
}
uint32_t Client::CAS(void* value,
                     const uint8_t* expected,
                     size_t expected_len,
                     const uint8_t* next,
                     size_t next_len) {
  auto& self = *static_cast<Client*>(value);
  return self.InCallback() && self.journal_
             ? Api().journal_cas(self.journal_, expected, expected_len, next,
                                 next_len)
             : CUSTOS_STATE_ERROR;
}
uint32_t Client::Backend(void* value,
                         uint32_t operation,
                         const uint8_t* id,
                         const uint8_t* record,
                         size_t record_len,
                         const uint8_t* key,
                         size_t key_len,
                         uint8_t* out,
                         size_t capacity,
                         size_t* written) {
  auto& self = *static_cast<Client*>(value);
  if (!self.InCallback() || !self.backend_.backend || !written)
    return CUSTOS_STATE_ERROR;
  *written = 0;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  try {
#endif
    if (operation == CUSTOS_BACKEND_ACQUIRE && self.adoption_pending_) {
      if (!id ||
          !std::equal(self.hardware_id_.begin(), self.hardware_id_.end(), id))
        return CUSTOS_IDENTITY_ERROR;
      const auto result = self.Admit(id, true);
      if (result == CUSTOS_OK)
        self.adoption_pending_ = false;
      return result;
    }
    return self.backend_.backend(self.backend_.context, operation, id, record,
                                 record_len, key, key_len, out, capacity,
                                 written);
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  } catch (...) {
    return CUSTOS_ADAPTER_ERROR;
  }
#endif
}
uint32_t Client::Key(void* value,
                     uint32_t operation,
                     const uint8_t* id,
                     uint8_t* key) {
  auto& self = *static_cast<Client*>(value);
  if (!self.InCallback() || !self.backend_.key_store)
    return CUSTOS_STATE_ERROR;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  try {
#endif
    return self.backend_.key_store(self.backend_.context, operation, id, key);
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  } catch (...) {
    return CUSTOS_ADAPTER_ERROR;
  }
#endif
}

uint32_t Client::HardwareKey(void* value,
                             uint32_t operation,
                             uint32_t protection,
                             const uint8_t* id,
                             uint8_t* key) {
  auto& self = *static_cast<Client*>(value);
  if (!self.InCallback() || !self.HardwareReady() || !id || !key)
    return CUSTOS_STATE_ERROR;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  try {
#endif
    return self.hardware_.key(self.hardware_.context, operation, protection, id,
                              key);
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
  } catch (...) {
    return CUSTOS_ADAPTER_ERROR;
  }
#endif
}
uint32_t Client::RetryRead(void* value,
                           const uint8_t* epoch,
                           uint8_t* out,
                           size_t capacity,
                           size_t* written) {
  auto& self = *static_cast<Client*>(value);
  if (!self.InCallback() || !self.HardwareReady() || !epoch || !written)
    return CUSTOS_STATE_ERROR;
  *written = 0;
  CustosBuffer bytes{};
  auto result = Api().retry_read(self.journal_, epoch, &bytes);
  if (result == CUSTOS_OK) {
    if (bytes.len > capacity || (bytes.len && (!bytes.data || !out))) {
      result = CUSTOS_INVALID;
    } else {
      if (bytes.len) {
        // SAFETY: SDK read allocation and caller capacity were checked above.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
        const std::span<const uint8_t> source(bytes.data, bytes.len);
        const std::span<uint8_t> destination(out, bytes.len);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
        std::ranges::copy(source, destination.begin());
      }
      *written = bytes.len;
    }
  }
  Api().buffer_free(&bytes);
  return result;
}
uint32_t Client::RetryCAS(void* value,
                          const uint8_t* epoch,
                          const uint8_t* expected,
                          size_t expected_len,
                          const uint8_t* next,
                          size_t next_len) {
  auto& self = *static_cast<Client*>(value);
  return self.InCallback() && self.HardwareReady() && epoch
             ? Api().retry_cas(self.journal_, epoch, expected, expected_len,
                               next, next_len)
             : CUSTOS_STATE_ERROR;
}

bool ParseVaultId(std::string_view text, std::array<uint8_t, 16>& out) {
  if (text.size() != 36)
    return false;
  const auto nibble = [](char value) -> int {
    if (value >= '0' && value <= '9')
      return value - '0';
    if (value >= 'a' && value <= 'f')
      return value - 'a' + 10;
    if (value >= 'A' && value <= 'F')
      return value - 'A' + 10;
    return -1;
  };
  std::array<uint8_t, 16> parsed{};
  size_t position = 0;
  for (size_t byte = 0; byte < parsed.size(); ++byte) {
    if (position == 8 || position == 13 || position == 18 || position == 23) {
      if (text[position++] != '-')
        return false;
    }
    const int high = nibble(text[position++]), low = nibble(text[position++]);
    if (high < 0 || low < 0)
      return false;
    parsed[byte] = static_cast<uint8_t>(high * 16 + low);
  }
  out = parsed;
  return true;
}
}  // namespace custos::windows
