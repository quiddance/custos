#include "custos_windows_storage.h"

#include <cassert>
#include <charconv>
#include <filesystem>
#include <string>

#if defined(NDEBUG)
#error This fixture requires active assertions.
#endif

using namespace custos::windows;
namespace sv = aven::windows::space_vault;
namespace vf = aven::windows::vault_files;
namespace {
constexpr DWORD kInjectedExit = 91;
constexpr char kSecret[] = "Synthetic cold creation secret9";
constexpr char kSentinel[] = "Original owned creation sentinel";
std::array<uint8_t, 32> Digest(std::wstring_view text) {
  assert(text.size() == 64);
  std::array<uint8_t, 32> result{};
  for (size_t index = 0; index < result.size(); ++index) {
    const auto digit = [](wchar_t ch) {
      if (ch >= L'0' && ch <= L'9')
        return static_cast<unsigned>(ch - L'0');
      if (ch >= L'a' && ch <= L'f')
        return static_cast<unsigned>(ch - L'a' + 10);
      if (ch >= L'A' && ch <= L'F')
        return static_cast<unsigned>(ch - L'A' + 10);
      assert(false);
      return 0u;
    };
    result[index] = static_cast<uint8_t>(digit(text[index * 2]) * 16 +
                                         digit(text[index * 2 + 1]));
  }
  return result;
}
struct Fault {
  Storage& storage;
  BackendCallbacks actual;
  static uint32_t Call(void* context,
                       uint32_t operation,
                       const uint8_t* id,
                       const uint8_t* record,
                       size_t record_len,
                       const uint8_t* key,
                       size_t key_len,
                       uint8_t* out,
                       size_t capacity,
                       size_t* written) {
    auto& self = *static_cast<Fault*>(context);
    const auto result =
        self.actual.backend(self.actual.context, operation, id, record,
                            record_len, key, key_len, out, capacity, written);
    if (operation == CUSTOS_BACKEND_CREATE && result == CUSTOS_OK) {
      const auto* mounted = self.storage.mounted();
      const auto* owner = self.storage.provider();
      const HANDLE process = self.storage.process_handle();
      assert(mounted && owner && process && owner->pid() && owner->birth());
      assert(GetProcessId(process) == owner->pid());
      assert(sv::Birth(process) == owner->birth());
      assert(vf::WriteNew(vf::Join(mounted->volume_path, L"owned-sentinel"),
                          kSentinel));
      // Only this fixture's exact hash-admitted provider is faulted. Exiting
      // this owned child without destructors preserves the cold journal/alias
      // boundary; otherwise Provider destruction could hide it by cleanup.
      assert(TerminateProcess(process, ERROR_PROCESS_ABORTED));
      assert(WaitForSingleObject(process, 30000) == WAIT_OBJECT_0);
      DWORD code = STILL_ACTIVE;
      assert(GetExitCodeProcess(process, &code) &&
             code == ERROR_PROCESS_ABORTED);
      ExitProcess(kInjectedExit);
    }
    return result;
  }
};
}  // namespace

int wmain(int count, wchar_t** arguments) {
  const bool child =
      count == 7 && std::wstring_view(arguments[1]) == L"--child";
  const int first = child ? 2 : 1;
  assert(count == first + 5);
  const std::wstring root(arguments[first]);
  assert(sv::AbsolutePath(root));
  StorageConfiguration config;
  assert(ParseVaultId("01234567-89ab-cdef-0123-456789abcdef", config.vault));
  config.control = vf::Join(root, L"control");
  config.data = vf::Join(config.control, L"data");
  config.alias = vf::Join(root, L"profile");
  config.identity = "Synthetic SDK cold creation identity\n";
  config.engine = {arguments[first + 1], Digest(arguments[first + 2])};
  config.controller = {arguments[first + 3], Digest(arguments[first + 4])};
  const auto utf8 = std::filesystem::path(config.control)
                        .append(L"journal.sqlite")
                        .u8string();
  const std::string journal(utf8.begin(), utf8.end());
  if (child) {
    Storage storage(config);
    Fault fault{storage, storage.callbacks()};
    Client client({&fault, &Fault::Call, nullptr});
    Buffer kit, id;
    assert(client.Prepare(config.vault, 1, kSecret) == CUSTOS_OK);
    assert(client.ExportPrepared(kit, id) == CUSTOS_OK);
    std::vector<uint8_t> readback;
    const std::array<std::wstring, 1> forbidden{config.control};
    assert(Storage::SaveRecoveryKit(vf::Join(root, L"saved-recovery-kit"),
                                    forbidden, kit.bytes(), readback));
    assert(client.OpenJournal(journal) == CUSTOS_OK);
    client.Create(readback);
    // Fault::Call must exit at the real first CREATE completion.
    return 3;
  }
  const DWORD attributes = GetFileAttributesW(root.c_str());
  const DWORD absent = GetLastError();
  assert(attributes == INVALID_FILE_ATTRIBUTES &&
         (absent == ERROR_FILE_NOT_FOUND || absent == ERROR_PATH_NOT_FOUND));
  assert(vf::Directory(root) && vf::Directory(config.control));
  // Parent keeps the exact new fixture root from being renamed/replaced.
  auto held = vf::OpenNode(root, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE);
  assert(held);
  std::array<wchar_t, 32768> module{};
  const DWORD length = GetModuleFileNameW(nullptr, module.data(),
                                          static_cast<DWORD>(module.size()));
  assert(length && length < module.size());
  std::wstring command =
      sv::Quote(std::wstring_view(module.data(), length)) + L" --child";
  for (int index = 1; index < count; ++index)
    command += L" " + sv::Quote(arguments[index]);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  assert(CreateProcessW(module.data(), command.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                        &process));
  sv::Handle fixture(process.hProcess), thread(process.hThread);
  const auto birth = sv::Birth(fixture.get());
  assert(birth && GetProcessId(fixture.get()) == process.dwProcessId);
  assert(WaitForSingleObject(fixture.get(), 120000) == WAIT_OBJECT_0);
  DWORD exit = STILL_ACTIVE;
  assert(GetExitCodeProcess(fixture.get(), &exit) && exit == kInjectedExit);
  assert(sv::Birth(fixture.get()) == birth);

  const auto state = vf::Read(vf::Join(config.control, L"native-state"), 512);
  assert(state && state->size() == 224);
  constexpr size_t phase_offset = 8 + 16 + 12 * 3 + 4 + 8;
  assert((*state)[phase_offset] == 4);
  auto alias = vf::OpenNode(config.alias, READ_CONTROL | FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE);
  const auto alias_id = alias ? vf::FileIdentity(alias.get()) : std::nullopt;
  const auto target = alias ? sv::MountTarget(alias.get()) : std::nullopt;
  // If the driver already removed the tag, this run did not exercise the gap.
  assert(alias_id && target && vf::PrivateACL(alias.get()));
  alias.reset();
  assert(target->starts_with(L"\\??\\"));
  const auto old_volume = sv::VirtualRoot(L"\\Device\\" + target->substr(4));
  assert(old_volume);
  const auto deadline = GetTickCount64() + 20000;
  for (;;) {
    sv::Handle live(CreateFileW(
        old_volume->c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    const DWORD error = live ? ERROR_SUCCESS : GetLastError();
    if (!live &&
        (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
         error == ERROR_NO_SUCH_DEVICE || error == ERROR_DEVICE_NOT_CONNECTED))
      break;
    assert(live && GetTickCount64() < deadline);
    Sleep(20);
  }
  Storage storage(config);
  Client client(storage.callbacks());
  assert(client.OpenJournal(journal) == CUSTOS_OK);
  assert(client.Load(config.vault) == CUSTOS_OK);
  uint32_t wait = 0;
  assert(storage.CheckAttempt(1000, &wait) == CUSTOS_OK);
  Buffer output;
  assert(client.Command(CUSTOS_RECOVER, "wrong-secret", {}, output) ==
         CUSTOS_AUTHENTICATION);
  assert(vf::Read(vf::Join(config.control, L"native-state"), 512) == state);
  alias = vf::OpenNode(config.alias, FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE);
  assert(alias && vf::FileIdentity(alias.get()) == alias_id &&
         sv::MountTarget(alias.get()) == target);
  alias.reset();
  assert(client.Command(CUSTOS_RECOVER, kSecret, {}, output) == CUSTOS_OK);
  assert(client.status() == CUSTOS_LOCKED);
  assert(client.Command(CUSTOS_UNLOCK, kSecret, {}, output) == CUSTOS_OK);
  assert(storage.mounted() &&
         vf::PrivateACL(storage.mounted()->directory.get()));
  const auto sentinel = vf::Read(
      vf::Join(storage.mounted()->volume_path, L"owned-sentinel"), 128);
  assert(sentinel &&
         std::string(sentinel->begin(), sentinel->end()) == kSentinel);
  assert(client.Command(CUSTOS_BEGIN_LOCK, {}, {}, output) == CUSTOS_OK);
  assert(client.Command(CUSTOS_FINISH_LOCK, {}, {}, output) == CUSTOS_OK);
  DWORD owner_exit = STILL_ACTIVE;
  assert(storage.process_handle() &&
         GetExitCodeProcess(storage.process_handle(), &owner_exit) &&
         owner_exit == 0 && !storage.owns_mount());
  assert(vf::Empty(config.alias));
  return 0;
}
