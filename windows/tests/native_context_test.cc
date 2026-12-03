#include "aven_crypto_windows_storage.h"

#include <cassert>
#include <filesystem>

#if defined(NDEBUG)
#error The native context fixture requires active assertions.
#endif
#if !defined(_WIN32)
#error Run native private-file tests on Windows.
#endif

using namespace aven::crypto::windows;
namespace vf = aven::windows::vault_files;
namespace {
uint32_t Retry(uint32_t failures) {
  return failures ? 5u : 0u;
}
// Force the production first counter write to fail after its reserved native
// state is durable, then reload the real SDK Creating intent in a new context.
void CreationAttemptGap(const std::wstring& app) {
  StorageConfiguration config;
  assert(ParseVaultId("11223344-5566-7788-99aa-bbccddeeff00", config.vault));
  config.control = vf::Join(app, L"creation-gap");
  config.data = vf::Join(config.control, L"data");
  config.alias = vf::Join(app, L"creation-gap-profile");
  config.identity = "Synthetic interrupted creation identity\n";
  assert(vf::Directory(config.control));
  const auto journal = std::filesystem::path(config.control)
                           .append(L"journal.sqlite")
                           .u8string();
  const std::string journal_utf8(journal.begin(), journal.end());
  const auto attempts = vf::Join(config.control, L"attempts");
  assert(vf::Directory(attempts));
  {
    Storage storage(config);
    Client client(storage.callbacks());
    Buffer kit, id;
    assert(client.Prepare(config.vault, 1, "creation-gap-secret9") == AVEN_OK);
    assert(client.ExportPrepared(kit, id) == AVEN_OK);
    assert(client.OpenJournal(journal_utf8) == AVEN_OK);
    assert(client.Create(kit.bytes()) == AVEN_ADAPTER_ERROR);
    assert(!storage.process_handle() && !storage.owns_mount());
    // Exact format offset: magic + vault + three root IDs + PID + birth.
    constexpr size_t phase_offset = 8 + 16 + 12 * 3 + 4 + 8;
    const auto state = vf::Read(vf::Join(config.control, L"native-state"), 512);
    assert(state && state->size() == 224 && (*state)[phase_offset] == 1);
  }
  assert(RemoveDirectoryW(attempts.c_str()));
  // Damaged is distinct from absent, including during reserved creation.
  assert(vf::WriteNew(attempts, "damaged"));
  {
    Storage storage(config);
    Client client(storage.callbacks());
    assert(client.OpenJournal(journal_utf8) == AVEN_OK);
    assert(client.Load(config.vault) == AVEN_OK);
    uint32_t wait = 99;
    assert(storage.CheckAttempt(1000, &wait) == AVEN_IDENTITY_ERROR);
    assert(vf::Read(attempts, 64) == std::optional(std::vector<uint8_t>{
                                         'd', 'a', 'm', 'a', 'g', 'e', 'd'}));
  }
  assert(DeleteFileW(attempts.c_str()));
  {
    Storage storage(config);
    Client client(storage.callbacks());
    assert(client.OpenJournal(journal_utf8) == AVEN_OK);
    assert(client.Load(config.vault) == AVEN_OK);
    uint32_t wait = 99;
    assert(storage.CheckAttempt(1000, &wait) == AVEN_OK && wait == 0);
    const auto initial = vf::Read(attempts, 64);
    assert(initial && initial->size() == 36);
    Buffer output;
    assert(client.Command(AVEN_RECOVER, "wrong-creation-secret", {}, output) ==
           AVEN_AUTHENTICATION);
    assert(vf::Read(attempts, 64) == initial);
    // Missing provider binaries still stop physical I/O, but correct auth now
    // reaches replay of CREATE instead of being stranded before SDK recovery.
    assert(client.Command(AVEN_RECOVER, "creation-gap-secret9", {}, output) ==
           AVEN_ADAPTER_ERROR);
    const auto state = vf::Read(vf::Join(config.control, L"native-state"), 512);
    constexpr size_t phase_offset = 8 + 16 + 12 * 3 + 4 + 8;
    assert(state && (*state)[phase_offset] == 4);
    assert(!storage.process_handle() && !storage.owns_mount());
    assert(DeleteFileW(attempts.c_str()));
    assert(storage.CheckAttempt(1001, &wait) == AVEN_IDENTITY_ERROR);
    assert(GetFileAttributesW(attempts.c_str()) == INVALID_FILE_ATTRIBUTES);
  }
}
uint32_t UnavailableHardware(void*,
                             uint32_t,
                             uint32_t,
                             const uint8_t*,
                             uint8_t*) {
  return AVEN_UNAVAILABLE;
}
void HardwareAdmission(const StorageConfiguration& config,
                       const std::string& journal) {
  Storage storage(config);
  const HardwareCallbacks hardware{nullptr, UnavailableHardware};
  {
    Client owner(storage.callbacks(), hardware);
    assert(owner.OpenHardwareJournal(config.vault, journal) == AVEN_OK);
    Client intruder(storage.callbacks(), hardware);
    assert(intruder.OpenHardwareJournal(config.vault, journal) == AVEN_BUSY);
    assert(intruder.OpenJournal(journal) == AVEN_OK);
    assert(intruder.Load(config.vault) == AVEN_BUSY);
    assert(owner.Load(config.vault) == AVEN_OK);
    const auto callbacks = storage.callbacks();
    size_t written = 0;
    assert(callbacks.backend(callbacks.context, AVEN_BACKEND_ACQUIRE,
                             config.vault.data(), nullptr, 0, nullptr, 0,
                             nullptr, 0, &written) == AVEN_BUSY);
  }
  // SDK RELEASE closes logical custody, not the OS lease or journal lifetime.
  Storage other(config);
  Client other_client(other.callbacks(), hardware);
  assert(other_client.OpenHardwareJournal(config.vault, journal) == AVEN_BUSY);
}
}  // namespace
int main(int argc, char** argv) {
  assert(argc == 2);
  const std::filesystem::path root(argv[1]);
  assert(root.is_absolute() && !std::filesystem::exists(root));
  assert(vf::Directory(root.native()));
  const auto app = (root / L"app").native(),
             external = (root / L"recovery").native();
  assert(vf::Directory(app) && vf::Directory(external));
  StorageConfiguration config;
  assert(ParseVaultId("00112233-4455-6677-8899-aabbccddeeff", config.vault));
  config.control = vf::Join(app, L"vault");
  config.data = vf::Join(config.control, L"data");
  config.alias = vf::Join(app, L"profile");
  config.identity = "Synthetic native context identity\n";
  // Missing binaries deliberately stop before any provider/desktop/driver
  // launch.
  assert(vf::Directory(config.control));
  const auto journal = std::filesystem::path(config.control)
                           .append(L"journal.sqlite")
                           .u8string();
  const std::string journal_utf8(journal.begin(), journal.end());
  const std::wstring kit_path = vf::Join(external, L"synthetic-kit");
  const std::array<std::wstring, 1> forbidden{app};
  std::vector<uint8_t> native_record;
  {
    Storage storage(config);
    Client client(storage.callbacks());
    Buffer kit, id;
    assert(client.Prepare(config.vault, 1, "synthetic-secret9") == AVEN_OK);
    assert(client.ExportPrepared(kit, id) == AVEN_OK);
    std::vector<uint8_t> readback;
    assert(!Storage::SaveRecoveryKit(vf::Join(app, L"forbidden-kit"), forbidden,
                                     kit.bytes(), readback));
    assert(
        Storage::SaveRecoveryKit(kit_path, forbidden, kit.bytes(), readback));
    assert(readback.size() == 90);
    assert(client.OpenJournal(journal_utf8) == AVEN_OK);
    assert(client.Create(readback) == AVEN_ADAPTER_ERROR);
    SecureZeroMemory(readback.data(), readback.size());
    readback.clear();
    assert(
        !Storage::SaveRecoveryKit(kit_path, forbidden, kit.bytes(), readback));
    assert(!storage.process_handle() && !storage.owns_mount());
    const auto bytes = vf::Read(vf::Join(config.control, L"native-state"), 512);
    assert(bytes && bytes->size() == 224);
    native_record = *bytes;
    // Failed Create consumed enrollment and retained its authenticated intent.
    // A second context cannot steal the first context's still-held native
    // lease.
    {
      Storage other(config);
      Client other_client(other.callbacks());
      assert(other_client.OpenJournal(journal_utf8) == AVEN_OK);
      assert(other_client.Load(config.vault) == AVEN_BUSY);
    }
    assert(client.DiscardPrepared() == AVEN_OK);
    assert(client.Load(config.vault) == AVEN_OK);
    uint32_t wait = 99;
    assert(storage.CheckAttempt(1000, &wait) == AVEN_OK && wait == 0);
    assert(storage.RecordAttempt(1000, &Retry, AVEN_AUTHENTICATION));
    assert(storage.CheckAttempt(1001, &wait) == AVEN_BUSY && wait == 4);
    const auto before = vf::Read(vf::Join(config.control, L"attempts"), 64);
    assert(before);
    assert(storage.RecordAttempt(1001, &Retry, AVEN_CANCELLED));
    assert(storage.RecordAttempt(1001, &Retry, AVEN_BUSY));
    assert(storage.RecordAttempt(1001, &Retry, AVEN_ADAPTER_ERROR));
    assert(vf::Read(vf::Join(config.control, L"attempts"), 64) == before);
  }
  {
    Storage storage(config);
    Client client(storage.callbacks());
    assert(client.OpenJournal(journal_utf8) == AVEN_OK);
    // Actual production encoder -> a fresh context's decoder and SDK reload.
    assert(client.Load(config.vault) == AVEN_OK);
    uint32_t wait = 0;
    assert(storage.CheckAttempt(1001, &wait) == AVEN_BUSY && wait == 4);
    auto attempt = vf::Read(vf::Join(config.control, L"attempts"), 64);
    assert(attempt);
    auto changed = *attempt;
    changed[0] ^= 1;
    assert(vf::Replace(
        vf::Join(config.control, L"attempts"),
        std::string_view(reinterpret_cast<const char*>(changed.data()),
                         changed.size())));
    assert(storage.CheckAttempt(1002, &wait) == AVEN_IDENTITY_ERROR);
    assert(!storage.RecordAttempt(1002, &Retry, AVEN_AUTHENTICATION));
    assert(vf::Read(vf::Join(config.control, L"attempts"), 64) ==
           std::optional(changed));
    assert(vf::Replace(
        vf::Join(config.control, L"attempts"),
        std::string_view(reinterpret_cast<const char*>(attempt->data()),
                         attempt->size())));
    assert(storage.RecordAttempt(1002, &Retry, AVEN_OK));
    assert(storage.CheckAttempt(1002, &wait) == AVEN_OK && wait == 0);
  }
  CreationAttemptGap(app);
  HardwareAdmission(config, journal_utf8);
  // Unknown native format is refused without resetting or mounting anything.
  auto changed = native_record;
  changed[0] ^= 1;
  assert(vf::Replace(
      vf::Join(config.control, L"native-state"),
      std::string_view(reinterpret_cast<const char*>(changed.data()),
                       changed.size())));
  {
    Storage storage(config);
    Client client(storage.callbacks());
    assert(client.OpenJournal(journal_utf8) == AVEN_OK);
    assert(client.Load(config.vault) != AVEN_OK);
    assert(!storage.process_handle() && !storage.owns_mount());
    assert(vf::Read(vf::Join(config.control, L"native-state"), 512) ==
           std::optional(changed));
  }
  return 0;
}
