#include "custos_windows_storage.h"

#include <charconv>
#include <cstring>
#include <limits>
#include <memory>

namespace custos::windows {
namespace {
namespace vf = aven::windows::vault_files;
namespace sv = aven::windows::space_vault;
struct Attempt {
  uint32_t failures = 0;
  double deadline = 0;
};
bool WriteAttempt(const StorageConfiguration&, const Attempt&);
constexpr size_t kNativeStateSize =
    8 + 16 + 12 + 12 + 12 + 4 + 8 + 4 + 4 + 128 + 16;
void Put(std::vector<uint8_t>& bytes, uint64_t value, size_t count) {
  for (size_t index = 0; index < count; ++index)
    bytes.push_back(static_cast<uint8_t>(value >> (index * 8)));
}
std::optional<uint64_t> Take(std::span<const uint8_t>& bytes, size_t count) {
  if (bytes.size() < count || count > 8)
    return std::nullopt;
  uint64_t value = 0;
  for (size_t index = 0; index < count; ++index)
    value |= uint64_t(bytes[index]) << (index * 8);
  bytes = bytes.subspan(count);
  return value;
}
void PutId(std::vector<uint8_t>& bytes, vf::Identity id) {
  Put(bytes, id.volume, 4);
  Put(bytes, id.high, 4);
  Put(bytes, id.low, 4);
}
bool TakeId(std::span<const uint8_t>& bytes, vf::Identity& id) {
  const auto volume = Take(bytes, 4), high = Take(bytes, 4),
             low = Take(bytes, 4);
  if (!volume || !high || !low)
    return false;
  id = {static_cast<DWORD>(*volume), static_cast<DWORD>(*high),
        static_cast<DWORD>(*low)};
  return true;
}
bool PrivateDirectory(const std::wstring& path, vf::Identity expected = {}) {
  auto node = vf::OpenNode(path, READ_CONTROL | FILE_READ_ATTRIBUTES);
  const auto id = node ? vf::FileIdentity(node.get()) : std::nullopt;
  return id && (!expected.volume || *id == expected) &&
         vf::Ordinary(node.get(), true) && vf::PrivateACL(node.get());
}
bool Absent(const std::wstring& path) {
  const DWORD attributes = GetFileAttributesW(sv::IoPath(path).c_str());
  const DWORD error = GetLastError();
  return attributes == INVALID_FILE_ATTRIBUTES &&
         (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND);
}
// This is extraction of the SDK's own typed, serialized callback record, not a
// parser for untrusted journal input. The coordinator authenticates before I/O.
std::optional<std::array<uint8_t, 16>> Operation(const uint8_t* bytes,
                                                 size_t size) {
  if (!bytes || size > 16384)
    return std::nullopt;
  const std::string_view text(reinterpret_cast<const char*>(bytes), size);
  constexpr std::string_view prefix = "\"operation\":[";
  const auto start = text.find(prefix);
  if (start == text.npos)
    return std::nullopt;
  auto remaining = text.substr(start + prefix.size());
  std::array<uint8_t, 16> result{};
  for (size_t index = 0; index < result.size(); ++index) {
    unsigned value = 0;
    const auto end = std::to_address(remaining.end());
    const auto parsed = std::from_chars(remaining.data(), end, value);
    if (parsed.ec != std::errc{} || value > 255 || parsed.ptr == end ||
        *parsed.ptr != (index + 1 == result.size() ? ']' : ','))
      return std::nullopt;
    result[index] = static_cast<uint8_t>(value);
    remaining.remove_prefix(static_cast<size_t>(parsed.ptr - remaining.data()) +
                            1);
  }
  return result;
}
}  // namespace

Storage::Storage(StorageConfiguration configuration)
    : config_(std::move(configuration)) {}
Storage::~Storage() = default;
BackendCallbacks Storage::callbacks() {
  return {this, &Call, nullptr, &Admit};
}
const sv::Root* Storage::mounted() const {
  return mounted_ ? &*mounted_ : nullptr;
}
HANDLE Storage::process_handle() const {
  return provider_ ? provider_->process_handle() : nullptr;
}
const sv::Provider* Storage::provider() const {
  return provider_.get();
}
bool Storage::owns_mount() const {
  return provider_ && provider_->OwnsMount(config_.alias);
}
uint32_t Storage::Admit(void* context,
                        const uint8_t* id,
                        const void* owner,
                        bool adopt) {
  auto& self = *static_cast<Storage*>(context);
  if (!id || !owner ||
      !std::equal(self.config_.vault.begin(), self.config_.vault.end(), id))
    return CUSTOS_IDENTITY_ERROR;
  const auto token = reinterpret_cast<uintptr_t>(owner);
  if (adopt) {
    if (!self.lease_ || self.released_ || self.preparation_owner_ != token)
      return CUSTOS_BUSY;
    self.preparation_owner_ = 0;
    return CUSTOS_OK;
  }
  if (self.preparation_owner_)
    return CUSTOS_BUSY;
  const auto result = self.Acquire();
  if (result == CUSTOS_OK)
    self.preparation_owner_ = token;
  return result;
}
uint32_t Storage::Acquire() {
  if (!config_.names.valid())
    return CUSTOS_INVALID;
  if (lease_) {
    if (!released_)
      return CUSTOS_BUSY;
    released_ = false;
    return CUSTOS_OK;
  }
  if (!PrivateDirectory(config_.control) ||
      config_.data != vf::Join(config_.control, L"data"))
    return CUSTOS_IDENTITY_ERROR;
  vf::PrivateSecurity security;
  if (!security.attributes())
    return CUSTOS_ADAPTER_ERROR;
  lease_ = sv::Handle(CreateFileW(
      sv::IoPath(vf::Join(config_.control, L"lease")).c_str(),
      GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, security.attributes(),
      OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!lease_ || !vf::Ordinary(lease_.get(), false) ||
      !vf::PrivateACL(lease_.get())) {
    lease_.reset();
    return CUSTOS_BUSY;
  }
  if (!ReadState() && !Absent(vf::Join(config_.control, L"native-state"))) {
    lease_.reset();
    return CUSTOS_IDENTITY_ERROR;
  }
  return CUSTOS_OK;
}
bool Storage::ReadState() {
  const auto path = vf::Join(config_.control, L"native-state");
  auto node = vf::OpenNode(path, READ_CONTROL | FILE_READ_DATA);
  if (!node || !vf::Ordinary(node.get(), false) || !vf::PrivateACL(node.get()))
    return false;
  const auto stored = vf::Read(path, 512);
  if (!stored || stored->size() != kNativeStateSize)
    return false;
  std::span<const uint8_t> bytes(*stored);
  constexpr std::string_view magic = "AVENCPP2";
  if (!std::equal(magic.begin(), magic.end(), bytes.begin()))
    return false;
  bytes = bytes.subspan(8);
  if (!std::equal(config_.vault.begin(), config_.vault.end(), bytes.begin()))
    return false;
  bytes = bytes.subspan(16);
  State next;
  if (!TakeId(bytes, next.data) || !TakeId(bytes, next.cipher) ||
      !TakeId(bytes, next.alias))
    return false;
  const auto owner = Take(bytes, 4), birth = Take(bytes, 8),
             phase = Take(bytes, 4), nt_size = Take(bytes, 4);
  if (!owner || !birth || !phase || *phase < 1 || *phase > 4 || !nt_size ||
      *nt_size > 128)
    return false;
  next.owner = static_cast<DWORD>(*owner);
  next.birth = *birth;
  next.phase = static_cast<uint32_t>(*phase);
  for (size_t index = 0; index < 128; ++index) {
    if (index < *nt_size) {
      if (!bytes[index] || bytes[index] > 127)
        return false;
      next.nt.push_back(static_cast<wchar_t>(bytes[index]));
    } else if (bytes[index])
      return false;
  }
  bytes = bytes.subspan(128);
  std::copy_n(bytes.begin(), 16, next.operation.begin());
  bytes = bytes.subspan(16);
  if (!bytes.empty() || (!next.nt.empty() && !sv::VirtualRoot(next.nt)))
    return false;
  state_ = std::move(next);
  have_state_ = true;
  return true;
}
bool Storage::WriteState() {
  if (state_.nt.size() > 128)
    return false;
  std::vector<uint8_t> bytes{'A', 'V', 'E', 'N', 'C', 'P', 'P', '2'};
  bytes.insert(bytes.end(), config_.vault.begin(), config_.vault.end());
  PutId(bytes, state_.data);
  PutId(bytes, state_.cipher);
  PutId(bytes, state_.alias);
  Put(bytes, state_.owner, 4);
  Put(bytes, state_.birth, 8);
  Put(bytes, state_.phase, 4);
  Put(bytes, state_.nt.size(), 4);
  for (wchar_t ch : state_.nt) {
    if (!ch || ch > 127)
      return false;
    bytes.push_back(static_cast<uint8_t>(ch));
  }
  bytes.resize(bytes.size() + 128 - state_.nt.size(), 0);
  bytes.insert(bytes.end(), state_.operation.begin(), state_.operation.end());
  if (bytes.size() != kNativeStateSize)
    return false;
  const bool written =
      vf::Replace(vf::Join(config_.control, L"native-state"),
                  std::string_view(reinterpret_cast<const char*>(bytes.data()),
                                   bytes.size()));
  have_state_ = have_state_ || written;
  return written;
}
bool Storage::CheckRoots() const {
  auto alias = vf::OpenNode(config_.alias, READ_CONTROL | FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE);
  return have_state_ && PrivateDirectory(config_.data, state_.data) &&
         PrivateDirectory(vf::Join(config_.data, L"cipher"), state_.cipher) &&
         alias && vf::FileIdentity(alias.get()) == state_.alias &&
         vf::PrivateACL(alias.get());
}
bool Storage::StartOwner() {
  if (!provider_ || (!provider_->Ready() && !owns_mount()))
    provider_ = std::make_unique<sv::Provider>(
        config_.engine, config_.controller, config_.names);
  if (!provider_->StartOwner())
    return false;
  state_.owner = provider_->pid();
  state_.birth = provider_->birth();
  if (state_.phase != 4)
    state_.phase = 3;
  return WriteState();
}
uint32_t Storage::Create(std::span<const uint8_t, 32> key,
                         std::span<const uint8_t, 16> operation) {
  if (have_state_) {
    if (!std::equal(operation.begin(), operation.end(),
                    state_.operation.begin()))
      return CUSTOS_CONFLICT;
    if (state_.phase == 2)
      return Recover(key, operation);
    if ((state_.phase != 1 && state_.phase != 4) || !CheckRoots())
      return CUSTOS_IDENTITY_ERROR;
    const bool same_owner = provider_ && provider_->Ready() &&
                            provider_->pid() == state_.owner &&
                            provider_->birth() == state_.birth;
    if (!same_owner && state_.owner &&
        !vf::RecordedOwnerStopped(state_.owner, state_.birth))
      return CUSTOS_BUSY;
    if (!same_owner && !state_.nt.empty()) {
      // Preserve the old owner/target until its exact withdrawn alias has been
      // reconciled. This is Creating replay, never a normal-unmount receipt.
      if (state_.phase != 4 || !state_.owner || !state_.birth)
        return CUSTOS_IDENTITY_ERROR;
      const auto volume = sv::VirtualRoot(state_.nt);
      if (!volume)
        return CUSTOS_IDENTITY_ERROR;
      sv::Handle live(CreateFileW(
          volume->c_str(), FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
      const DWORD error = live ? ERROR_SUCCESS : GetLastError();
      if (live ||
          (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND &&
           error != ERROR_NO_SUCH_DEVICE &&
           error != ERROR_DEVICE_NOT_CONNECTED))
        return CUSTOS_BUSY;
      // Same held no-follow mechanism as Provider::RetireCrashedAlias. Deny
      // writers/rename while matching the whole target and clearing only tag.
      auto alias =
          vf::OpenNode(config_.alias,
                       READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES |
                           FILE_WRITE_ATTRIBUTES,
                       FILE_SHARE_READ);
      BY_HANDLE_FILE_INFORMATION actual{};
      if (!alias || !GetFileInformationByHandle(alias.get(), &actual) ||
          vf::FileIdentity(alias.get()) != state_.alias ||
          !vf::PrivateACL(alias.get()))
        return CUSTOS_IDENTITY_ERROR;
      if (actual.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        const auto target = sv::MountTarget(alias.get());
        const auto expected =
            L"\\??\\" +
            state_.nt.substr(std::wstring_view(L"\\Device\\").size());
        if (!target || target->size() != expected.size() ||
            CompareStringOrdinal(
                target->data(), static_cast<int>(target->size()),
                expected.data(), static_cast<int>(expected.size()),
                TRUE) != CSTR_EQUAL)
          return CUSTOS_IDENTITY_ERROR;
      }
      vf::PrivateSecurity security;
      if (!security.Apply(alias.get(), true))
        return CUSTOS_ADAPTER_ERROR;
      if (actual.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        std::array<DWORD, 2> tag{IO_REPARSE_TAG_MOUNT_POINT, 0};
        DWORD count = 0;
        if (!DeviceIoControl(alias.get(), FSCTL_DELETE_REPARSE_POINT,
                             tag.data(), static_cast<DWORD>(sizeof(tag)),
                             nullptr, 0, &count, nullptr))
          return CUSTOS_ADAPTER_ERROR;
      }
      if (!vf::Ordinary(alias.get(), true) ||
          vf::FileIdentity(alias.get()) != state_.alias ||
          !vf::PrivateACL(alias.get()) || !vf::Empty(config_.alias))
        return CUSTOS_IDENTITY_ERROR;
    }
    state_.phase = 4;
    if (!WriteState() || !StartOwner())
      return CUSTOS_ADAPTER_ERROR;
    if (!mounted_ && owns_mount()) {
      auto verified = provider_->Inspect(config_.alias);
      if (verified && verified->nt_path == state_.nt)
        mounted_ = std::move(verified);
    }
    if (!mounted_) {
      // A pinned empty creation directory is safe to initialize. Existing
      // configuration/ciphertext is opened with the SDK key, never overwritten.
      const auto cipher = vf::Join(config_.data, L"cipher");
      if (vf::Empty(cipher) && !provider_->Initialize(cipher, key))
        return CUSTOS_ADAPTER_ERROR;
      const auto opened = Open(key, operation);
      if (opened != CUSTOS_OK)
        return opened;
    }
    return VerifyIdentity(true) ? CUSTOS_OK : CUSTOS_ADAPTER_ERROR;
  }
  if (!Absent(config_.data) || !Absent(config_.alias) ||
      !vf::Directory(config_.data) ||
      !vf::Directory(vf::Join(config_.data, L"cipher")) ||
      !vf::Directory(config_.alias))
    return CUSTOS_IDENTITY_ERROR;
  auto data = vf::OpenNode(config_.data, FILE_READ_ATTRIBUTES);
  auto cipher =
      vf::OpenNode(vf::Join(config_.data, L"cipher"), FILE_READ_ATTRIBUTES);
  auto alias = vf::OpenNode(config_.alias,
                            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES);
  const auto data_id = data ? vf::FileIdentity(data.get()) : std::nullopt;
  const auto alias_id = alias ? vf::FileIdentity(alias.get()) : std::nullopt;
  const auto cipher_id = cipher ? vf::FileIdentity(cipher.get()) : std::nullopt;
  vf::PrivateSecurity security;
  if (!data_id || !cipher_id || !alias_id || !security.Apply(alias.get(), true))
    return CUSTOS_ADAPTER_ERROR;
  state_.data = *data_id;
  state_.cipher = *cipher_id;
  state_.alias = *alias_id;
  state_.phase = 1;
  std::copy(operation.begin(), operation.end(), state_.operation.begin());
  data.reset();
  cipher.reset();
  alias.reset();
  if (!WriteState() || !WriteAttempt(config_, {}))
    return CUSTOS_ADAPTER_ERROR;
  state_.phase = 4;
  if (!WriteState() || !StartOwner() ||
      !provider_->Initialize(vf::Join(config_.data, L"cipher"), key))
    return CUSTOS_ADAPTER_ERROR;
  const auto opened = Open(key, operation);
  return opened == CUSTOS_OK && VerifyIdentity(true) ? CUSTOS_OK
                                                   : CUSTOS_ADAPTER_ERROR;
}
uint32_t Storage::Open(std::span<const uint8_t, 32> key,
                       std::span<const uint8_t, 16> operation) {
  if (!CheckRoots() || !vf::Empty(config_.alias) || !StartOwner())
    return CUSTOS_IDENTITY_ERROR;
  std::copy(operation.begin(), operation.end(), state_.operation.begin());
  auto root =
      provider_->Mount(vf::Join(config_.data, L"cipher"), config_.alias, key);
  if (!root || !vf::PrivateACL(root->directory.get()))
    return CUSTOS_ADAPTER_ERROR;
  mounted_ = std::move(root);
  state_.nt = mounted_->nt_path;
  auto alias = vf::OpenNode(
      config_.alias, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
  vf::PrivateSecurity security;
  if (!alias || vf::FileIdentity(alias.get()) != state_.alias ||
      !security.Apply(alias.get(), true) || !WriteState())
    return CUSTOS_ADAPTER_ERROR;
  return CUSTOS_OK;
}
bool Storage::VerifyIdentity(bool create) {
  if (!mounted_)
    return false;
  const auto folder = vf::Join(mounted_->volume_path, L".aven-private");
  const auto path = vf::Join(folder, L"Identity");
  if (create && Absent(path)) {
    if (state_.phase != 4)
      return false;
    if (Absent(folder)) {
      if (!vf::Empty(mounted_->volume_path) || !vf::Directory(folder))
        return false;
    } else {
      if (!PrivateDirectory(folder) || !vf::Empty(folder))
        return false;
      WIN32_FIND_DATAW entry{};
      const HANDLE search = FindFirstFileW(
          sv::IoPath(vf::Join(mounted_->volume_path, L"*")).c_str(), &entry);
      if (search == INVALID_HANDLE_VALUE)
        return false;
      bool expected_only = true;
      do {
        const std::wstring_view name(entry.cFileName);
        if (name != L"." && name != L".." && name != L".aven-private")
          expected_only = false;
      } while (FindNextFileW(search, &entry));
      const DWORD ended = GetLastError();
      FindClose(search);
      if (!expected_only || ended != ERROR_NO_MORE_FILES)
        return false;
    }
    if (!vf::WriteNew(path, config_.identity))
      return false;
  }
  auto parent = vf::OpenNode(folder, READ_CONTROL);
  auto file = vf::OpenNode(path, READ_CONTROL | FILE_READ_DATA);
  const auto bytes = vf::Read(path, 512);
  return parent && file && vf::Ordinary(parent.get(), true) &&
         vf::Ordinary(file.get(), false) && vf::PrivateACL(parent.get()) &&
         vf::PrivateACL(file.get()) && bytes &&
         std::string(bytes->begin(), bytes->end()) == config_.identity;
}
bool Storage::RecordClosed(std::span<const uint8_t, 16> operation) {
  // Unmount acknowledgement and the exact owner's normal exit are checked by
  // Seal. Commit a fresh durable operation/identity receipt, not a data rescan.
  state_.phase = 2;
  std::copy(operation.begin(), operation.end(), state_.operation.begin());
  return WriteState();
}
uint32_t Storage::Seal(std::span<const uint8_t, 16> operation) {
  mounted_.reset();
  if (owns_mount() && (!provider_->Unmount(config_.alias) ||
                       !provider_->last_unmount().command_accepted))
    return CUSTOS_BUSY;
  if (provider_) {
    if (!provider_->StopWhenUnmounted())
      return CUSTOS_BUSY;
    DWORD code = STILL_ACTIVE;
    if (!GetExitCodeProcess(provider_->process_handle(), &code) || code != 0)
      return CUSTOS_ADAPTER_ERROR;
  }
  if (!CheckRoots() || !PrivateDirectory(config_.alias, state_.alias) ||
      !vf::Empty(config_.alias) || !RecordClosed(operation))
    return CUSTOS_ADAPTER_ERROR;
  return CUSTOS_OK;
}
uint32_t Storage::Recover(std::span<const uint8_t, 32> key,
                          std::span<const uint8_t, 16> operation) {
  if (!CheckRoots())
    return CUSTOS_IDENTITY_ERROR;
  if (mounted_ || owns_mount()) {
    // A prior SDK journal error may have withheld the grant after a verified
    // mount. The caller has drained consumers before invoking recovery.
    if (!mounted_ && provider_ && owns_mount()) {
      auto verified = provider_->Inspect(config_.alias);
      if (verified && verified->nt_path == state_.nt)
        mounted_ = std::move(verified);
    }
    if (!mounted_ || !VerifyIdentity(false))
      return CUSTOS_BUSY;
    const auto sealed = Seal(operation);
    if (sealed != CUSTOS_OK)
      return sealed;
  }
  if (state_.owner && !vf::RecordedOwnerStopped(state_.owner, state_.birth))
    return CUSTOS_BUSY;
  if (!state_.nt.empty()) {
    BY_HANDLE_FILE_INFORMATION expected{};
    expected.dwVolumeSerialNumber = state_.alias.volume;
    expected.nFileIndexHigh = state_.alias.high;
    expected.nFileIndexLow = state_.alias.low;
    sv::AliasRetirementObservation observation;
    if (!sv::RetireAlias(config_.alias, expected, state_.nt, false,
                         &observation) &&
        !(state_.phase == 2 &&
          observation.stage == sv::AliasRetirementStage::kVolumeError &&
          observation.volume_error == ERROR_NO_SUCH_DEVICE &&
          PrivateDirectory(config_.alias, state_.alias) &&
          vf::Empty(config_.alias)))
      return CUSTOS_BUSY;
  }
  const auto opened = Open(key, operation);
  if (opened != CUSTOS_OK || !VerifyIdentity(false))
    return CUSTOS_ADAPTER_ERROR;
  return Seal(operation);
}
bool Storage::RelocateClosedAlias(const std::wstring& path) {
  if (mounted_ || owns_mount() || state_.phase != 2 ||
      !PrivateDirectory(path, state_.alias) || !vf::Empty(path))
    return false;
  config_.alias = path;
  return true;
}
uint32_t Storage::Call(void* context,
                       uint32_t operation,
                       const uint8_t* id,
                       const uint8_t* record,
                       size_t record_len,
                       const uint8_t* key,
                       size_t key_len,
                       uint8_t* out,
                       size_t capacity,
                       size_t* written) {
  auto& self = *static_cast<Storage*>(context);
  *written = 0;
  if (!id ||
      !std::equal(self.config_.vault.begin(), self.config_.vault.end(), id))
    return CUSTOS_IDENTITY_ERROR;
  if (operation == CUSTOS_BACKEND_ACQUIRE)
    return self.Acquire();
  if (operation == CUSTOS_BACKEND_RELEASE) {
    // The callback releases SDK custody; retain the OS lease until this context
    // is destroyed after the Client has also closed its SQLite handle.
    self.released_ = true;
    return CUSTOS_OK;
  }
  if (!self.lease_)
    return CUSTOS_STATE_ERROR;
  const auto ticket = Operation(record, record_len);
  if (!ticket)
    return CUSTOS_INVALID;
  if (operation == CUSTOS_BACKEND_SEAL)
    return self.Seal(*ticket);
  if (operation >= CUSTOS_BACKEND_PREPARE_MIGRATION)
    return CUSTOS_UNAVAILABLE;
  if (!key || key_len != 32)
    return CUSTOS_INVALID;
  const std::span<const uint8_t, 32> secret(key, 32);
  if (operation == CUSTOS_BACKEND_CREATE)
    return self.Create(secret, *ticket);
  if (operation == CUSTOS_BACKEND_RECOVER)
    return self.Recover(secret, *ticket);
  if (operation != CUSTOS_BACKEND_OPEN)
    return CUSTOS_INVALID;
  const auto opened = self.Open(secret, *ticket);
  if (opened != CUSTOS_OK || !self.VerifyIdentity(false))
    return CUSTOS_ADAPTER_ERROR;
  const auto& path = self.config_.alias;
  const int count = WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
      nullptr, 0, nullptr, nullptr);
  if (count <= 0 || static_cast<size_t>(count) > capacity || !out)
    return CUSTOS_INVALID;
  if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
                          static_cast<int>(path.size()),
                          reinterpret_cast<char*>(out), count, nullptr,
                          nullptr) != count)
    return CUSTOS_ADAPTER_ERROR;
  *written = static_cast<size_t>(count);
  return CUSTOS_OK;
}

namespace {
std::optional<std::wstring> FinalName(HANDLE file) {
  std::array<wchar_t, 32768> name{};
  const DWORD count = GetFinalPathNameByHandleW(
      file, name.data(), static_cast<DWORD>(name.size()),
      FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
  if (!count || count >= name.size())
    return std::nullopt;
  return std::wstring(name.data(), count);
}
bool Inside(std::wstring_view child, std::wstring_view parent) {
  while (parent.size() > 1 && parent.back() == L'\\')
    parent.remove_suffix(1);
  return child.size() >= parent.size() &&
         CompareStringOrdinal(child.data(), static_cast<int>(parent.size()),
                              parent.data(), static_cast<int>(parent.size()),
                              TRUE) == CSTR_EQUAL &&
         (child.size() == parent.size() || child[parent.size()] == L'\\');
}
bool ReadAttempt(const StorageConfiguration& config, Attempt& attempt) {
  const auto path = vf::Join(config.control, L"attempts");
  auto file = vf::OpenNode(path, READ_CONTROL | FILE_READ_DATA);
  if (!file || !vf::Ordinary(file.get(), false) || !vf::PrivateACL(file.get()))
    return false;
  const auto saved = vf::Read(path, 36);
  if (!saved || saved->size() != 36 ||
      std::string(saved->begin(), saved->begin() + 8) != "AVENTRY2" ||
      !std::equal(config.vault.begin(), config.vault.end(), saved->begin() + 8))
    return false;
  std::span<const uint8_t> bytes(*saved);
  bytes = bytes.subspan(24);
  const auto failures = Take(bytes, 4), deadline = Take(bytes, 8);
  if (!failures || !deadline || *failures > 10)
    return false;
  attempt.failures = static_cast<uint32_t>(*failures);
  attempt.deadline = std::bit_cast<double>(*deadline);
  return std::isfinite(attempt.deadline) && attempt.deadline >= 0;
}
bool WriteAttempt(const StorageConfiguration& config, const Attempt& attempt) {
  std::vector<uint8_t> bytes{'A', 'V', 'E', 'N', 'T', 'R', 'Y', '2'};
  bytes.insert(bytes.end(), config.vault.begin(), config.vault.end());
  Put(bytes, attempt.failures, 4);
  Put(bytes, std::bit_cast<uint64_t>(attempt.deadline), 8);
  return vf::Replace(
      vf::Join(config.control, L"attempts"),
      std::string_view(reinterpret_cast<const char*>(bytes.data()),
                       bytes.size()));
}
}  // namespace
uint32_t Storage::CheckAttempt(double now, uint32_t* wait_seconds) {
  if (!lease_ || released_)
    return CUSTOS_STATE_ERROR;
  if (!wait_seconds || !std::isfinite(now) || now < 0)
    return CUSTOS_INVALID;
  *wait_seconds = 0;
  Attempt attempt;
  if (!ReadAttempt(config_, attempt)) {
    // The first attempt write follows the reserved creation record. Only that
    // exact pre-provider, unpublished empty tree may complete a missing write.
    // Damaged counters and every later native phase remain fail-closed.
    if (!Absent(vf::Join(config_.control, L"attempts")) || !have_state_ ||
        state_.phase != 1 || state_.owner || state_.birth ||
        !state_.nt.empty() || !CheckRoots() ||
        !vf::Empty(vf::Join(config_.data, L"cipher")) ||
        !vf::Empty(config_.alias) || !WriteAttempt(config_, {}))
      return CUSTOS_IDENTITY_ERROR;
  }
  if (attempt.deadline > now) {
    *wait_seconds = static_cast<uint32_t>(
        std::min(900.0, std::ceil(attempt.deadline - now)));
    return CUSTOS_BUSY;
  }
  return CUSTOS_OK;
}
bool Storage::RecordAttempt(double now,
                            uint32_t (*retry)(uint32_t),
                            uint32_t authentication_result) {
  if (!lease_ || released_ || !retry || !std::isfinite(now) || now < 0)
    return false;
  if (authentication_result != CUSTOS_OK &&
      authentication_result != CUSTOS_AUTHENTICATION)
    return true;
  Attempt attempt;
  if (!ReadAttempt(config_, attempt))
    return false;
  if (authentication_result == CUSTOS_AUTHENTICATION) {
    attempt.failures = std::min<uint32_t>(10, attempt.failures + 1);
    const uint32_t seconds = retry(attempt.failures);
    if (seconds > 900 || !std::isfinite(now + seconds))
      return false;
    attempt.deadline = seconds ? now + seconds : 0;
  } else {
    attempt = {};
  }
  return WriteAttempt(config_, attempt);
}
bool Storage::SaveRecoveryKit(const std::wstring& destination,
                              std::span<const std::wstring> forbidden_roots,
                              std::span<const uint8_t> kit,
                              std::vector<uint8_t>& readback) {
  if (!readback.empty())
    SecureZeroMemory(readback.data(), readback.size());
  readback.clear();
  if (kit.size() != 90 || forbidden_roots.empty() ||
      !sv::AbsolutePath(destination))
    return false;
  const auto last = destination.find_last_of(L'\\');
  if (last == destination.npos || last < 2 || last + 1 == destination.size())
    return false;
  std::vector<sv::Handle> parents;
  std::wstring current = destination.substr(0, 3);
  size_t position = 3;
  while (true) {
    auto node = vf::OpenNode(current, FILE_READ_ATTRIBUTES, FILE_SHARE_READ);
    if (!node || !vf::Ordinary(node.get(), true))
      return false;
    parents.emplace_back(std::move(node));
    if (position > last)
      break;
    const auto next = destination.find(L'\\', position);
    if (next == destination.npos || next > last)
      return false;
    const auto part = destination.substr(position, next - position);
    if (part.empty() || part == L"." || part == L".." || part.back() == L'.' ||
        part.back() == L' ')
      return false;
    current = vf::Join(current, part);
    position = next + 1;
  }
  const auto parent = FinalName(parents.back().get());
  if (!parent)
    return false;
  for (const auto& root : forbidden_roots) {
    auto node = vf::OpenNode(root, FILE_READ_ATTRIBUTES,
                             FILE_SHARE_READ | FILE_SHARE_WRITE);
    const auto final = node ? FinalName(node.get()) : std::nullopt;
    if (!node || !vf::Ordinary(node.get(), true) || !final ||
        Inside(*parent, *final))
      return false;
  }
  vf::PrivateSecurity security;
  if (!security.attributes())
    return false;
  sv::Handle file(CreateFileW(
      sv::IoPath(destination).c_str(),
      GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, security.attributes(),
      CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!file || !vf::Ordinary(file.get(), false) || !vf::PrivateACL(file.get()))
    return false;
  DWORD count = 0;
  LARGE_INTEGER beginning{};
  if (!WriteFile(file.get(), kit.data(), static_cast<DWORD>(kit.size()), &count,
                 nullptr) ||
      count != kit.size() || !FlushFileBuffers(file.get()) ||
      !SetFilePointerEx(file.get(), beginning, nullptr, FILE_BEGIN))
    return false;
  readback.resize(kit.size());
  if (!ReadFile(file.get(), readback.data(),
                static_cast<DWORD>(readback.size()), &count, nullptr) ||
      count != readback.size() ||
      !std::equal(kit.begin(), kit.end(), readback.begin())) {
    SecureZeroMemory(readback.data(), readback.size());
    readback.clear();
    return false;
  }
  return true;
}
}  // namespace custos::windows
