#ifndef CUSTOS_WINDOWS_PROVIDER_H_
#define CUSTOS_WINDOWS_PROVIDER_H_

#include "custos_windows_names.h"
#include "custos_windows_native.h"

#include <winioctl.h>
#include <sddl.h>

#include <bit>
#include <cwchar>
#include <cstring>
#include <map>
#include <set>
#include <thread>
#include <utility>

#if defined(AVEN_SPACE_VAULT_TESTING)
#include <cstdio>
#endif

namespace aven::windows::space_vault {
using ::custos::windows::ProviderNames;

class Handle {
 public:
  Handle() = default;
  explicit Handle(HANDLE value) : value_(value) {}
  ~Handle() { reset(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  Handle(Handle&& other) noexcept : value_(other.release()) {}
  Handle& operator=(Handle&& other) noexcept {
    reset(other.release());
    return *this;
  }
  HANDLE get() const { return value_; }
  explicit operator bool() const {
    return value_ && value_ != INVALID_HANDLE_VALUE;
  }
  HANDLE release() { return std::exchange(value_, nullptr); }
  void reset(HANDLE value = nullptr) {
    if (*this)
      CloseHandle(value_);
    value_ = value;
  }

 private:
  HANDLE value_ = nullptr;
};

inline std::wstring Quote(std::wstring_view value) {
  std::wstring result = L"\"";
  size_t slashes = 0;
  for (const auto character : value) {
    if (character == L'\\') {
      ++slashes;
      continue;
    }
    result.append(slashes * (character == L'\"' ? 2 : 1), L'\\');
    slashes = 0;
    if (character == L'\"')
      result.push_back(L'\\');
    result.push_back(character);
  }
  result.append(slashes * 2, L'\\');
  result.push_back(L'\"');
  return result;
}

inline std::optional<std::wstring> AbsolutePath(std::wstring_view value) {
  if (value.size() < 3 || value.size() > 240 || value[1] != L':' ||
      value[2] != L'\\' || value.find_first_of(L"\r\n\"*?|<>") != value.npos ||
      value.find(L':', 2) != value.npos || value.find(wchar_t(0)) != value.npos)
    return std::nullopt;
  std::array<wchar_t, 512> buffer{};
  const std::wstring text(value);
  const DWORD length = GetFullPathNameW(
      text.c_str(), static_cast<DWORD>(buffer.size()), buffer.data(), nullptr);
  if (!length || length >= buffer.size())
    return std::nullopt;
  std::wstring result(buffer.data(), length);
  while (result.size() > 3 && result.back() == L'\\')
    result.pop_back();
  return result == value ? std::optional(result) : std::nullopt;
}

template <typename Buffer>
inline bool TextEquals(const Buffer& value, std::wstring_view expected) {
  const auto bytes = std::span(value);
  return expected.size() < bytes.size() && bytes[expected.size()] == 0 &&
         std::ranges::equal(bytes.first(expected.size()), expected);
}

// API spelling only: callers retain their canonical paths and admission checks.
inline std::wstring IoPath(const std::wstring& path) {
  if (path.size() >= 3 &&
      ((path[0] >= L'A' && path[0] <= L'Z') ||
       (path[0] >= L'a' && path[0] <= L'z')) &&
      path[1] == L':' && path[2] == L'\\')
    return L"\\\\?\\" + path;
  return path;
}

inline bool PlainDirectory(const std::wstring& path, bool empty) {
  if (!AbsolutePath(path))
    return false;
  for (size_t end = 3; end <= path.size();) {
    const auto current = path.substr(0, end);
    const DWORD attributes = GetFileAttributesW(IoPath(current).c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
      return false;
    if (end == path.size())
      break;
    const auto separator = path.find(L'\\', end + 1);
    end = separator == path.npos ? path.size() : separator;
  }
  if (!empty)
    return true;
  WIN32_FIND_DATAW entry{};
  const HANDLE search = FindFirstFileW(IoPath(path + L"\\*").c_str(), &entry);
  if (search == INVALID_HANDLE_VALUE)
    return false;
  bool clean = true;
  do {
    if (!TextEquals(entry.cFileName, L".") &&
        !TextEquals(entry.cFileName, L"..")) {
      clean = false;
      break;
    }
  } while (FindNextFileW(search, &entry));
  const DWORD terminal = GetLastError();
  FindClose(search);
  return clean && terminal == ERROR_NO_MORE_FILES;
}

inline uint64_t Birth(HANDLE process) {
  FILETIME created{}, exited{}, kernel{}, user{};
  if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
    return 0;
  return (uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
}

inline std::optional<std::array<uint8_t, 32>> FileHash(HANDLE file) {
  BY_HANDLE_FILE_INFORMATION info{};
  LARGE_INTEGER size{};
  if (!GetFileInformationByHandle(file, &info) || info.nNumberOfLinks != 1 ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
      !GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
      size.QuadPart > 64 * 1024 * 1024)
    return std::nullopt;
  NativeHashAlgorithm provider;
  if (BCryptOpenAlgorithmProvider(&provider.value, BCRYPT_SHA256_ALGORITHM,
                                  nullptr, 0) < 0)
    return std::nullopt;
  BCRYPT_HASH_HANDLE hash = nullptr;
  if (BCryptCreateHash(provider.value, &hash, nullptr, 0, nullptr, 0, 0) < 0)
    return std::nullopt;
  std::array<uint8_t, 65536> buffer{};
  bool valid = true;
  uint64_t total = 0;
  for (;;) {
    DWORD count = 0;
    if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                  &count, nullptr)) {
      valid = false;
      break;
    }
    total += count;
    if (!count)
      break;
    if (total > uint64_t(size.QuadPart) ||
        BCryptHashData(hash, buffer.data(), count, 0) < 0) {
      valid = false;
      break;
    }
  }
  std::array<uint8_t, 32> result{};
  valid = valid && total == uint64_t(size.QuadPart) &&
          BCryptFinishHash(hash, result.data(),
                           static_cast<ULONG>(result.size()), 0) >= 0;
  BCryptDestroyHash(hash);
  return valid ? std::optional(result) : std::nullopt;
}

struct Binary {
  std::wstring path;
  std::array<uint8_t, 32> sha256{};
};

inline Handle AdmitBinary(const Binary& binary) {
  if (!AbsolutePath(binary.path))
    return {};
  const auto separator = binary.path.rfind(L'\\');
  if (separator == binary.path.npos ||
      !PlainDirectory(binary.path.substr(0, separator), false))
    return {};
  Handle file(CreateFileW(binary.path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                          nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
                          nullptr));
  const auto actual = file ? FileHash(file.get()) : std::nullopt;
  return actual && *actual == binary.sha256 ? std::move(file) : Handle{};
}

inline std::vector<wchar_t> Environment(
    std::wstring_view owner,
    DWORD provider,
    uint64_t birth,
    const ProviderNames& names = ProviderNames::Legacy()) {
  if (!names.valid())
    return {};
  struct Less {
    bool operator()(const std::wstring& left, const std::wstring& right) const {
      return _wcsicmp(left.c_str(), right.c_str()) < 0;
    }
  };
  std::map<std::wstring, std::wstring, Less> entries;
  for (const auto name :
       {L"SystemRoot", L"WINDIR", L"SystemDrive", L"TEMP", L"TMP",
        L"USERPROFILE", L"LOCALAPPDATA", L"APPDATA", L"PROGRAMDATA"}) {
    const DWORD size = GetEnvironmentVariableW(name, nullptr, 0);
    if (!size || size > 32768)
      continue;
    std::wstring value(size, 0);
    const DWORD count = GetEnvironmentVariableW(name, value.data(), size);
    if (count && count < size) {
      value.resize(count);
      entries[name] = std::move(value);
    }
  }
  entries[names.environment + L"_OWNER"] = owner;
  entries[names.environment + L"_PROVIDER_PID"] = std::to_wstring(provider);
  entries[names.environment + L"_PROVIDER_BIRTH"] = std::to_wstring(birth);
  std::vector<wchar_t> result;
  for (const auto& [name, value] : entries) {
    const auto line = name + L"=" + value;
    result.insert(result.end(), line.begin(), line.end());
    result.push_back(0);
  }
  result.push_back(0);
  return result;
}

inline bool SameFile(const BY_HANDLE_FILE_INFORMATION& left,
                     const BY_HANDLE_FILE_INFORMATION& right) {
  return left.dwVolumeSerialNumber == right.dwVolumeSerialNumber &&
         left.nFileIndexHigh == right.nFileIndexHigh &&
         left.nFileIndexLow == right.nFileIndexLow;
}

inline std::optional<std::wstring> VirtualRoot(std::wstring_view nt) {
  constexpr std::wstring_view prefix = L"\\Device\\Volume{";
  if (!nt.starts_with(prefix) || nt.size() != prefix.size() + 38 ||
      !nt.ends_with(L"}\\"))
    return std::nullopt;
  const std::wstring uuid(nt.substr(prefix.size(), 36));
  std::string ascii;
  ascii.reserve(uuid.size());
  for (const wchar_t value : uuid) {
    if (value > 0x7f)
      return std::nullopt;
    ascii.push_back(static_cast<char>(value));
  }
  if (!CanonicalId(ascii))
    return std::nullopt;
  return L"\\\\?\\GLOBALROOT" + std::wstring(nt);
}

inline std::optional<std::wstring> MountTarget(HANDLE alias) {
  std::array<uint8_t, MAXIMUM_REPARSE_DATA_BUFFER_SIZE> data{};
  DWORD count = 0, tag = 0;
  uint16_t offset = 0, length = 0;
  if (!DeviceIoControl(alias, FSCTL_GET_REPARSE_POINT, nullptr, 0, data.data(),
                       static_cast<DWORD>(data.size()), &count, nullptr) ||
      count < 16)
    return std::nullopt;
  tag = uint32_t(data[0]) | (uint32_t(data[1]) << 8) |
        (uint32_t(data[2]) << 16) | (uint32_t(data[3]) << 24);
  offset = uint16_t(data[8]) | (uint16_t(data[9]) << 8);
  length = uint16_t(data[10]) | (uint16_t(data[11]) << 8);
  if (tag != IO_REPARSE_TAG_MOUNT_POINT || !length || (offset & 1) ||
      (length & 1) || 16u + offset + length > count)
    return std::nullopt;
  std::wstring result(length / 2, 0);
  const auto utf16 = std::span(data).subspan(16u + offset, length);
  for (size_t index = 0; index < result.size(); ++index)
    result[index] = static_cast<wchar_t>(uint16_t(utf16[index * 2]) |
                                         (uint16_t(utf16[index * 2 + 1]) << 8));
  return result;
}

enum class AliasRetirementStage {
  kInvalidRoot,
  kVolumeStillAccessible,
  kVolumeError,
  kAliasOpen,
  kAliasIdentity,
  kAliasTarget,
  kTagDelete,
  kRetired,
  kAlreadyOrdinary,
};
struct AliasRetirementObservation {
  AliasRetirementStage stage = AliasRetirementStage::kInvalidRoot;
  DWORD volume_error = 0, error = 0;
  bool withdrew_device = false, crash_withdrawal = false;
};

inline bool RetireAlias(const std::wstring& path,
                        const BY_HANDLE_FILE_INFORMATION& expected,
                        const std::wstring& nt,
                        bool normal_unmount_accepted = false,
                        AliasRetirementObservation* observation = nullptr) {
  AliasRetirementObservation local;
  auto& result = observation ? *observation : local;
  result = {};
  const auto failed = [&](AliasRetirementStage stage, DWORD error) {
    result.stage = stage;
    result.error = error;
    SetLastError(error);
    return false;
  };
  const auto volume = VirtualRoot(nt);
  if (!volume)
    return failed(AliasRetirementStage::kInvalidRoot, ERROR_INVALID_NAME);
  Handle live(
      CreateFileW(volume->c_str(), FILE_READ_ATTRIBUTES,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
  result.volume_error = live ? ERROR_SUCCESS : GetLastError();
  if (live)
    return failed(AliasRetirementStage::kVolumeStillAccessible, ERROR_BUSY);
  // Dokany's dispatch/create paths return STATUS_NO_SUCH_DEVICE while an
  // accepted unmount is pending. This exception is qualified by our exact
  // controller acknowledgement, never a general path/permission fallback.
  result.withdrew_device =
      normal_unmount_accepted && result.volume_error == ERROR_NO_SUCH_DEVICE;
  if (result.volume_error != ERROR_FILE_NOT_FOUND &&
      result.volume_error != ERROR_PATH_NOT_FOUND && !result.withdrew_device)
    return failed(AliasRetirementStage::kVolumeError, result.volume_error);
  Handle alias(CreateFileW(
      IoPath(path).c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  BY_HANDLE_FILE_INFORMATION actual{};
  if (!alias)
    return failed(AliasRetirementStage::kAliasOpen, GetLastError());
  if (!GetFileInformationByHandle(alias.get(), &actual))
    return failed(AliasRetirementStage::kAliasIdentity, GetLastError());
  if (!SameFile(actual, expected))
    return failed(AliasRetirementStage::kAliasIdentity, ERROR_FILE_INVALID);
  if (!(actual.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
    result.stage = AliasRetirementStage::kAlreadyOrdinary;
    return true;
  }
  alias.reset(CreateFileW(
      IoPath(path).c_str(), FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!alias)
    return failed(AliasRetirementStage::kAliasOpen, GetLastError());
  if (!GetFileInformationByHandle(alias.get(), &actual))
    return failed(AliasRetirementStage::kAliasIdentity, GetLastError());
  if (!SameFile(actual, expected))
    return failed(AliasRetirementStage::kAliasIdentity, ERROR_FILE_INVALID);
  const auto target = MountTarget(alias.get());
  const auto wanted =
      L"\\??\\" + nt.substr(std::wstring_view(L"\\Device\\").size());
  if (!target || _wcsicmp(target->c_str(), wanted.c_str()))
    return failed(AliasRetirementStage::kAliasTarget,
                  ERROR_INVALID_REPARSE_DATA);
  std::array<DWORD, 2> clear{IO_REPARSE_TAG_MOUNT_POINT, 0};
  DWORD count = 0;
  if (!DeviceIoControl(alias.get(), FSCTL_DELETE_REPARSE_POINT, clear.data(),
                       static_cast<DWORD>(sizeof(clear)), nullptr, 0, &count,
                       nullptr))
    return failed(AliasRetirementStage::kTagDelete, GetLastError());
  result.stage = AliasRetirementStage::kRetired;
  return true;
}

struct Root {
  Handle directory;
  DWORD serial = 0;
  std::wstring volume_path;
  std::wstring nt_path;
  BY_HANDLE_FILE_INFORMATION file{};
};

inline std::optional<std::wstring> UserObjectName(HANDLE object) {
  std::array<wchar_t, 256> text{};
  DWORD needed = 0;
  if (!object || !GetUserObjectInformationW(object, UOI_NAME, text.data(),
                                            sizeof(text), &needed))
    return std::nullopt;
  const auto end = std::ranges::find(text, wchar_t(0));
  if (end == text.begin() || end == text.end())
    return std::nullopt;
  return std::wstring(text.begin(), end);
}

class PrivateDesktop {
 public:
  PrivateDesktop();
  ~PrivateDesktop();
  PrivateDesktop(const PrivateDesktop&) = delete;
  PrivateDesktop& operator=(const PrivateDesktop&) = delete;

  bool Create(std::wstring_view owner) {
    if (value_ || owner.size() != 32 ||
        owner.find_first_not_of(L"0123456789ABCDEF") != owner.npos)
      return false;
    const HDESK caller = GetThreadDesktop(GetCurrentThreadId());
    const auto caller_name = UserObjectName(caller);
    const auto station = UserObjectName(GetProcessWindowStation());
    if (!caller_name || !station || station->find(L'\\') != station->npos)
      return false;
    Handle token;
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token))
      return false;
    token.reset(raw_token);
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (size < sizeof(TOKEN_USER) || size > 65536)
      return false;
    std::vector<uint8_t> bytes(size);
    if (!GetTokenInformation(token.get(), TokenUser, bytes.data(), size, &size))
      return false;
    std::array<uint8_t, sizeof(TOKEN_USER)> header{};
    std::ranges::copy(std::span(bytes).first<sizeof(TOKEN_USER)>(),
                      header.begin());
    const auto user = std::bit_cast<TOKEN_USER>(header);
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(user.User.Sid, &sid))
      return false;
    static_assert(kAccess == 0x200cf);
    const std::wstring policy = L"O:" + std::wstring(sid) +
                                L"D:P(A;;0x200cf;;;SY)(A;;0x200cf;;;" + sid +
                                L")";
    LocalFree(sid);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            policy.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
      return false;
    const auto expected = Policy(descriptor);
    if (!expected) {
      LocalFree(descriptor);
      return false;
    }
    name_ = L"CustosVault." + std::wstring(owner);
    path_ = *station + L"\\" + name_;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    Creation request{name_, security};
    // This runs on the storage worker. The creation-only thread owns no UI or
    // hooks and exits before its desktop handle is transferred to this owner.
    std::thread creator([&request] { CreateOnFreshThread(&request); });
    creator.join();
    LocalFree(descriptor);
    value_ = request.desktop;
    if (!value_) {
      SetLastError(request.error);
      return false;
    }
    if (caller != GetThreadDesktop(GetCurrentThreadId()) ||
        UserObjectName(caller) != caller_name)
      return false;
    policy_ = *expected;
    return Verify();
  }

  bool Verify() const {
    BOOL input = TRUE;
    USEROBJECTFLAGS flags{};
    DWORD needed = 0;
    SECURITY_INFORMATION requested =
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    std::array<DWORD, 1024> descriptor{};
    if (!value_ || UserObjectName(value_) != name_ ||
        !GetUserObjectInformationW(value_, UOI_IO, &input, sizeof(input),
                                   &needed) ||
        input ||
        !GetUserObjectInformationW(value_, UOI_FLAGS, &flags, sizeof(flags),
                                   &needed) ||
        flags.fInherit || flags.dwFlags ||
        !GetUserObjectSecurity(value_, &requested, descriptor.data(),
                               sizeof(descriptor), &needed))
      return false;
    return Policy(descriptor.data()) == policy_;
  }
  bool Close() {
    if (!value_)
      return true;
    if (!CloseDesktop(value_))
      return false;
    value_ = nullptr;
    return true;
  }
  HDESK get() const { return value_; }
  const std::wstring& name() const { return name_; }
  const std::wstring& path() const { return path_; }
  static std::optional<bool> Exists(const std::wstring& name) {
    Creation request{name};
    if (!EnumDesktopsW(GetProcessWindowStation(), &FindExisting,
                       reinterpret_cast<LPARAM>(&request)))
      return std::nullopt;
    return request.existing;
  }

 private:
  static constexpr ACCESS_MASK kAccess =
      READ_CONTROL | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS |
      DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_HOOKCONTROL |
      DESKTOP_ENUMERATE;
  static std::optional<std::wstring> Policy(PSECURITY_DESCRIPTOR value) {
    LPWSTR text = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
            value, SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text,
            nullptr))
      return std::nullopt;
    std::wstring result(text);
    LocalFree(text);
    return result;
  }
  struct Creation {
    std::wstring name;
    SECURITY_ATTRIBUTES security{};
    HDESK desktop = nullptr;
    DWORD error = ERROR_SUCCESS;
    bool existing = false;
  };
  static BOOL CALLBACK FindExisting(LPWSTR name, LPARAM context) {
    auto& request = *reinterpret_cast<Creation*>(context);
    if (CompareStringOrdinal(name, -1, request.name.c_str(), -1, TRUE) ==
        CSTR_EQUAL)
      request.existing = true;
    return TRUE;
  }
  static DWORD WINAPI CreateOnFreshThread(void* context) {
    auto& request = *static_cast<Creation*>(context);
    const auto exists = Exists(request.name);
    if (!exists) {
      request.error = GetLastError();
      return 0;
    }
    if (*exists) {
      request.error = ERROR_ALREADY_EXISTS;
      return 0;
    }
    request.desktop = CreateDesktopW(request.name.c_str(), nullptr, nullptr, 0,
                                     kAccess, &request.security);
    if (!request.desktop)
      request.error = GetLastError();
    return 0;
  }
  HDESK value_ = nullptr;
  std::wstring name_, path_, policy_;
};

inline PrivateDesktop::PrivateDesktop() = default;
inline PrivateDesktop::~PrivateDesktop() {
  if (value_)
    CloseDesktop(value_);
}

// One application process owns this job; children never inherit its handle.
class Provider {
 public:
  Provider(Binary engine,
           Binary controller,
           ProviderNames names = ProviderNames::Legacy());
  ~Provider();
  Provider(const Provider&) = delete;
  Provider& operator=(const Provider&) = delete;

  // Starts only the owned namespaced receiver; no init/mount command is sent.
  bool StartOwner() { return Start(); }

  bool Initialize(const std::wstring& cipher,
                  std::span<const uint8_t, 32> key) {
    return PlainDirectory(cipher, true) && Start() &&
           Command(L"--init=" + Quote(cipher) + L" --volumename=" +
                       Quote(names_.volume) +
                       L" --scryptn=17 "
                       L"--streams=1",
                   key);
  }

  std::optional<Root> Mount(const std::wstring& cipher,
                            const std::wstring& profile,
                            std::span<const uint8_t, 32> key) {
    if (mounted_.contains(profile) || !PlainDirectory(cipher, false) ||
        !PlainDirectory(profile, true) || !Start())
      return std::nullopt;
    MountRecord record;
    Handle placeholder(CreateFileW(
        IoPath(profile).c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!placeholder ||
        !GetFileInformationByHandle(placeholder.get(), &record.alias))
      return std::nullopt;
    mounted_.emplace(profile, std::move(record));
    if (Command(L"--mount=" + Quote(cipher) + L" --drive=" + Quote(profile) +
                    L" --deny-other-sessions=1 --deny-services=1",
                key)) {
      auto root = Inspect(profile);
      if (root) {
        mounted_.at(profile).published = true;
        return root;
      }
    }
    Unmount(profile);
    return std::nullopt;
  }

  bool StopWhenUnmounted() {
    if (!mounted_.empty())
      return false;
    if (!process_)
      return desktop_.Close();
    if (WaitForSingleObject(process_.get(), 0) == WAIT_OBJECT_0)
      return Birth(process_.get()) == birth_ && desktop_.Close();
    Command(L"--exit", std::nullopt, true);
    return WaitForSingleObject(process_.get(), 5000) == WAIT_OBJECT_0 &&
           Birth(process_.get()) == birth_ && desktop_.Close();
  }
#if defined(AVEN_SPACE_VAULT_TESTING)
  void SetControllerTimeoutForTesting(DWORD timeout) {
    controller_timeout_ = std::clamp<DWORD>(timeout, 10, 60000);
  }
  void TraceStartForTesting(const char* stage) const {
    struct RestoreError {
      DWORD value = GetLastError();
      ~RestoreError() { SetLastError(value); }
    } restore;
    const DWORD original_error = restore.value;
    SetLastError(ERROR_SUCCESS);
    const bool desktop_valid = desktop_.Verify();
    const DWORD desktop_error = GetLastError();
    SetLastError(ERROR_SUCCESS);
    DWORD exit_code = 0;
    const bool exit_valid =
        process_ && GetExitCodeProcess(process_.get(), &exit_code);
    const DWORD exit_error = GetLastError();
    const DWORD wait =
        process_ ? WaitForSingleObject(process_.get(), 0) : WAIT_FAILED;
    ReceiverSearch search{pid_, names_.Receiver(owner_)};
    SetLastError(ERROR_SUCCESS);
    const bool enumerated =
        desktop_.get() && EnumDesktopWindows(desktop_.get(), &FindReceiver,
                                             reinterpret_cast<LPARAM>(&search));
    const DWORD enum_error = GetLastError();
    SetLastError(ERROR_SUCCESS);
    const HDESK foreign =
        search.thread ? GetThreadDesktop(search.thread) : nullptr;
    const DWORD foreign_error = GetLastError();
    SetLastError(ERROR_SUCCESS);
    const auto foreign_name = UserObjectName(foreign);
    const DWORD name_error = GetLastError();
    SetLastError(ERROR_SUCCESS);
    Handle pipe;
    if (process_) {
      const auto path = names_.Pipe(owner_);
      pipe.reset(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_EXISTING, 0, nullptr));
    }
    const DWORD pipe_error = GetLastError();
    SetLastError(ERROR_SUCCESS);
    ULONG peer = 0;
    const bool peer_valid =
        pipe && GetNamedPipeServerProcessId(pipe.get(), &peer);
    const DWORD peer_error = GetLastError();
    std::fprintf(
        stdout,
        "START stage=%s original_error=%lu desktop=%p verify=%d "
        "verify_error=%lu process=%p pid=%lu birth=%llu ready=%d wait=%lu "
        "exit_valid=%d exit=%lu exit_error=%lu enum=%d enum_error=%lu "
        "matches=%u receiver=%p thread=%lu foreign_desktop=%p "
        "foreign_error=%lu "
        "foreign_name_valid=%d foreign_name_equal=%d name_error=%lu "
        "pipe=%d pipe_error=%lu peer_valid=%d peer=%lu peer_error=%lu\n",
        stage, original_error, static_cast<void*>(desktop_.get()),
        desktop_valid, desktop_error, static_cast<void*>(process_.get()), pid_,
        static_cast<unsigned long long>(process_ ? Birth(process_.get()) : 0),
        Ready(), wait, exit_valid, exit_code, exit_error, enumerated,
        enum_error, search.count, static_cast<void*>(search.window),
        search.thread, static_cast<void*>(foreign), foreign_error,
        foreign_name.has_value(), foreign_name == desktop_.name(), name_error,
        !!pipe, pipe_error, peer_valid, peer, peer_error);
    std::fflush(stdout);
    pipe.reset();
  }
#endif

  struct UnmountObservation {
    AliasRetirementObservation alias;
    bool command_accepted = false;
    DWORD plain_error = 0;
  };
  const UnmountObservation& last_unmount() const { return last_unmount_; }

  bool Unmount(const std::wstring& profile) {
    // No force or global unmount: live consumers must close first.
    last_unmount_ = {};
    auto found = mounted_.find(profile);
    if (found == mounted_.end())
      return false;
    const auto retire = [&] {
      if (RetireCrashedAlias(profile, &last_unmount_.alias))
        return true;
      if (last_unmount_.alias.crash_withdrawal)
        return false;
      return RetireAlias(profile, found->second.alias, found->second.nt,
                         found->second.normal_unmounted, &last_unmount_.alias);
    };
    if (!found->second.normal_unmounted && PlainDirectory(profile, true)) {
      if (found->second.published) {
        if (found->second.nt.empty() || !retire())
          return false;
      } else {
        // A plain stub is not terminal proof for an unpublished command. Only
        // the sole owner's observed normal exit excludes a delayed attach.
        if (mounted_.size() != 1)
          return false;
        if (Ready()) {
          Command(L"--exit", std::nullopt, true);
          if (WaitForSingleObject(process_.get(), 5000) != WAIT_OBJECT_0)
            return false;
        }
        if (!process_ ||
            WaitForSingleObject(process_.get(), 0) != WAIT_OBJECT_0 ||
            Birth(process_.get()) != birth_)
          return false;
      }
    }
    if (!PlainDirectory(profile, true)) {
      if (found->second.nt.empty() && !Ready()) {
        // The exact owner is dead, so it cannot publish a later command. Read
        // only its recorded stub's tag; never follow or unmount another target.
        Handle alias(CreateFileW(
            IoPath(profile).c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        BY_HANDLE_FILE_INFORMATION actual{};
        const auto target = alias ? MountTarget(alias.get()) : std::nullopt;
        if (!alias || !GetFileInformationByHandle(alias.get(), &actual) ||
            !SameFile(actual, found->second.alias) || !target ||
            !target->starts_with(L"\\??\\Volume{"))
          return false;
        const auto nt = L"\\Device\\" + target->substr(4);
        if (!VirtualRoot(nt))
          return false;
        found->second.nt = nt;
      }
      if (found->second.nt.empty()) {
        auto observed = Inspect(profile);
        if (!observed)
          return false;
      }
      if (!retire()) {
        if (!found->second.normal_unmounted) {
          if (!Ready() ||
              !Command(L"--unmount=" + Quote(profile), std::nullopt))
            return false;
          found->second.normal_unmounted = true;
        }
        last_unmount_.command_accepted = true;
        const auto deadline = GetTickCount64() + 3000;
        while (!retire()) {
          if (GetTickCount64() >= deadline)
            return false;
          WaitForSingleObject(process_.get(), 20);
        }
      }
      last_unmount_.command_accepted = found->second.normal_unmounted;
      const auto deadline = GetTickCount64() + 3000;
      while (!PlainDirectory(profile, true)) {
        last_unmount_.plain_error = GetLastError();
        if (GetTickCount64() >= deadline)
          return false;
        WaitForSingleObject(process_.get(), 20);
      }
    }
    Handle alias(CreateFileW(
        IoPath(profile).c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION actual{};
    if (!alias || !GetFileInformationByHandle(alias.get(), &actual) ||
        !SameFile(actual, found->second.alias))
      return false;
    mounted_.erase(profile);
    return true;
  }

  bool Ready() const {
    return job_ && process_ && pid_ && birth_ &&
           WaitForSingleObject(process_.get(), 0) == WAIT_TIMEOUT &&
           Birth(process_.get()) == birth_;
  }
  HANDLE process_handle() const { return process_.get(); }
  DWORD pid() const { return pid_; }
  uint64_t birth() const { return birth_; }
  HDESK desktop_handle() const { return desktop_.get(); }
  const std::wstring& desktop_name() const { return desktop_.name(); }
  bool isolated_desktop() const { return desktop_.Verify(); }
  HWND receiver_window() const {
    if (!Ready() || !desktop_.Verify())
      return nullptr;
    ReceiverSearch search{pid_, names_.Receiver(owner_)};
    if (!EnumDesktopWindows(desktop_.get(), &FindReceiver,
                            reinterpret_cast<LPARAM>(&search)) ||
        search.count != 1)
      return nullptr;
    return search.window;
  }
  bool OwnsMount(const std::wstring& profile) const {
    return mounted_.contains(profile);
  }

  // Only an already published mount record can prove a dead owner's volume
  // withdrawal. This reads cached ownership; it never adopts a path or alias.
  bool ConfirmWithdrawn(const std::wstring& profile,
                        std::wstring_view verified_nt,
                        DWORD* volume_error = nullptr) const {
    const auto found = mounted_.find(profile);
    if (found == mounted_.end() || !found->second.published ||
        !found->second.root.dwVolumeSerialNumber ||
        found->second.nt != verified_nt || !process_ || !pid_ || !birth_ ||
        WaitForSingleObject(process_.get(), 0) != WAIT_OBJECT_0 ||
        GetProcessId(process_.get()) != pid_ || Birth(process_.get()) != birth_)
      return false;
    const auto volume = VirtualRoot(found->second.nt);
    if (!volume)
      return false;
    Handle live(CreateFileW(
        volume->c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    const DWORD error = live ? ERROR_SUCCESS : GetLastError();
    if (volume_error)
      *volume_error = error;
    return !live &&
           (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
            error == ERROR_NO_SUCH_DEVICE ||
            error == ERROR_DEVICE_NOT_CONNECTED);
  }

  std::optional<Root> Inspect(const std::wstring& profile) const {
    const auto found = mounted_.find(profile);
    if (!Ready() || found == mounted_.end())
      return std::nullopt;
    Root result;
    result.directory.reset(CreateFileW(
        IoPath(profile).c_str(), FILE_LIST_DIRECTORY | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    std::array<wchar_t, 256> label{}, filesystem{};
    DWORD maximum = 0, flags = 0;
    if (!result.directory ||
        !GetVolumeInformationByHandleW(
            result.directory.get(), label.data(),
            static_cast<DWORD>(label.size()), &result.serial, &maximum, &flags,
            filesystem.data(), static_cast<DWORD>(filesystem.size())) ||
        !TextEquals(label, names_.volume) || !TextEquals(filesystem, L"NTFS") ||
        !result.serial)
      return std::nullopt;
    std::array<wchar_t, 1024> resolved{};
    const DWORD count =
        GetFinalPathNameByHandleW(result.directory.get(), resolved.data(),
                                  static_cast<DWORD>(resolved.size()),
                                  FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
    if (!count || count >= resolved.size() ||
        !GetFileInformationByHandle(result.directory.get(), &result.file))
      return std::nullopt;
    result.nt_path.assign(resolved.data(), count);
    const auto volume = VirtualRoot(result.nt_path);
    if (!volume || result.file.dwVolumeSerialNumber != result.serial ||
        (result.file.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !(result.file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
      return std::nullopt;
    Handle alias(CreateFileW(
        IoPath(profile).c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    const auto target = alias ? MountTarget(alias.get()) : std::nullopt;
    const auto wanted =
        L"\\??\\" +
        result.nt_path.substr(std::wstring_view(L"\\Device\\").size());
    if (!alias || !GetFileInformationByHandle(alias.get(), &info) ||
        !SameFile(info, found->second.alias) || !target ||
        _wcsicmp(target->c_str(), wanted.c_str()) ||
        info.dwVolumeSerialNumber == result.serial)
      return std::nullopt;
    auto& record = found->second;
    if (!record.nt.empty() &&
        (record.nt != result.nt_path || !SameFile(record.root, result.file)))
      return std::nullopt;
    // First inspection occurs on the mount worker before publication. Later
    // leased inspections read immutable proof fields and may run concurrently.
    if (record.nt.empty()) {
      record.nt = result.nt_path;
      record.root = result.file;
    }
    result.volume_path = *volume;
    return result;
  }

 private:
  struct ReceiverSearch {
    DWORD pid;
    std::wstring title;
    HWND window = nullptr;
    DWORD thread = 0;
    unsigned count = 0;
  };
  static BOOL CALLBACK FindReceiver(HWND window, LPARAM context) {
    auto& search = *reinterpret_cast<ReceiverSearch*>(context);
    DWORD pid = 0;
    const DWORD thread = GetWindowThreadProcessId(window, &pid);
    std::array<wchar_t, 32> type{};
    std::array<wchar_t, 128> title{};
    if (thread && pid == search.pid &&
        GetClassNameW(window, type.data(), static_cast<int>(type.size())) &&
        TextEquals(type, L"#32770") &&
        GetWindowTextW(window, title.data(), static_cast<int>(title.size())) &&
        TextEquals(title, search.title)) {
      search.window = window;
      search.thread = thread;
      ++search.count;
    }
    return TRUE;
  }

  bool RetireCrashedAlias(const std::wstring& profile,
                          AliasRetirementObservation* observation) const {
    const auto found = mounted_.find(profile);
    DWORD volume_error = ERROR_SUCCESS;
    if (found == mounted_.end() ||
        !ConfirmWithdrawn(profile, found->second.nt, &volume_error))
      return false;
    AliasRetirementObservation result;
    result.volume_error = volume_error;
    result.crash_withdrawal = true;
    const auto failed = [&](AliasRetirementStage stage, DWORD error) {
      result.stage = stage;
      result.error = error;
      if (observation)
        *observation = result;
      SetLastError(error);
      return false;
    };
    // Hold the original physical stub against both writers and rename while
    // checking its recorded identity/target and clearing only its reparse tag.
    Handle alias(CreateFileW(
        IoPath(profile).c_str(), FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION actual{};
    if (!alias)
      return failed(AliasRetirementStage::kAliasOpen, GetLastError());
    if (!GetFileInformationByHandle(alias.get(), &actual))
      return failed(AliasRetirementStage::kAliasIdentity, GetLastError());
    if (!SameFile(actual, found->second.alias))
      return failed(AliasRetirementStage::kAliasIdentity, ERROR_FILE_INVALID);
    if (actual.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
      const auto target = MountTarget(alias.get());
      const auto wanted =
          L"\\??\\" +
          found->second.nt.substr(std::wstring_view(L"\\Device\\").size());
      if (!target || target->size() != wanted.size() ||
          CompareStringOrdinal(target->data(), static_cast<int>(target->size()),
                               wanted.data(), static_cast<int>(wanted.size()),
                               TRUE) != CSTR_EQUAL)
        return failed(AliasRetirementStage::kAliasTarget,
                      ERROR_INVALID_REPARSE_DATA);
      std::array<DWORD, 2> clear{IO_REPARSE_TAG_MOUNT_POINT, 0};
      DWORD count = 0;
      if (!DeviceIoControl(alias.get(), FSCTL_DELETE_REPARSE_POINT,
                           clear.data(), static_cast<DWORD>(sizeof(clear)),
                           nullptr, 0, &count, nullptr))
        return failed(AliasRetirementStage::kTagDelete, GetLastError());
      result.stage = AliasRetirementStage::kRetired;
    } else {
      result.stage = AliasRetirementStage::kAlreadyOrdinary;
    }
    if (observation)
      *observation = result;
    return true;
  }

  bool Start() {
    if (!names_.valid())
      return false;
    if (process_)
      return Ready();
    engine_file_ = AdmitBinary(engine_);
    controller_file_ = AdmitBinary(controller_);
    if (!engine_file_ || !controller_file_)
      return false;
    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(),
                        static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
      return false;
    constexpr std::wstring_view digits = L"0123456789ABCDEF";
    owner_.clear();
    for (const auto byte : random) {
      owner_.push_back(digits[byte >> 4]);
      owner_.push_back(digits[byte & 15]);
    }
    job_.reset(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job_ ||
        !SetInformationJobObject(job_.get(), JobObjectExtendedLimitInformation,
                                 &limits, sizeof(limits)))
      return false;
    if (!desktop_.Close() || !desktop_.Create(owner_)) {
#if defined(AVEN_SPACE_VAULT_TESTING)
      TraceStartForTesting("desktop-setup-failed");
#endif
      return false;
    }
#if defined(AVEN_SPACE_VAULT_TESTING)
    TraceStartForTesting("desktop-created");
#endif
    process_ = Launch(engine_.path, L"--tray", nullptr, desktop_.path());
    if (!process_) {
#if defined(AVEN_SPACE_VAULT_TESTING)
      TraceStartForTesting("engine-launch-failed");
#endif
      return false;
    }
    pid_ = GetProcessId(process_.get());
    birth_ = Birth(process_.get());
#if defined(AVEN_SPACE_VAULT_TESTING)
    TraceStartForTesting("engine-launched");
#endif
    const auto pipe = names_.Pipe(owner_);
    const auto deadline = GetTickCount64() + 10000;
    while (Ready() && GetTickCount64() < deadline) {
      if (!receiver_window()) {
        WaitForSingleObject(process_.get(), 20);
        continue;
      }
      Handle probe(CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                               nullptr, OPEN_EXISTING, 0, nullptr));
      ULONG actual = 0;
      if (probe && GetNamedPipeServerProcessId(probe.get(), &actual) &&
          actual == pid_)
        return true;
      WaitForSingleObject(process_.get(), 20);
    }
#if defined(AVEN_SPACE_VAULT_TESTING)
    TraceStartForTesting("before-start-failure-cleanup");
#endif
    job_.reset();
    if (WaitForSingleObject(process_.get(), 5000) == WAIT_OBJECT_0)
      process_.reset();
    return false;
  }

  Handle Launch(const std::wstring& executable,
                std::wstring_view arguments,
                HANDLE input,
                std::wstring_view desktop = {}) {
    Handle null(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, 0, nullptr));
    if (!null)
      return {};
    Handle inherited_null;
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), null.get(), GetCurrentProcess(),
                         &duplicate, 0, TRUE, DUPLICATE_SAME_ACCESS))
      return {};
    inherited_null.reset(duplicate);
    std::array<HANDLE, 2> inherited{input ? input : inherited_null.get(),
                                    inherited_null.get()};
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<uint8_t> storage(size);
    STARTUPINFOEXW startup{};
    std::wstring selected_desktop(desktop);
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.lpDesktop =
        selected_desktop.empty() ? nullptr : selected_desktop.data();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[1];
    startup.StartupInfo.hStdError = inherited[1];
    startup.lpAttributeList =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0,
                                           &size))
      return {};
    const bool listed = UpdateProcThreadAttribute(
        startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited.data(), input ? sizeof(inherited) : sizeof(HANDLE), nullptr,
        nullptr);
    auto environment = Environment(owner_, pid_, birth_, names_);
    auto command = Quote(executable) + L" " + std::wstring(arguments);
    PROCESS_INFORMATION child{};
    const bool created =
        listed && !environment.empty() &&
        CreateProcessW(
            executable.c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW |
                EXTENDED_STARTUPINFO_PRESENT,
            environment.data(), nullptr, &startup.StartupInfo, &child);
    DeleteProcThreadAttributeList(startup.lpAttributeList);
    if (!created)
      return {};
    Handle process(child.hProcess), thread(child.hThread);
    if (!AssignProcessToJobObject(job_.get(), process.get()) ||
        ResumeThread(thread.get()) == DWORD(-1)) {
      TerminateProcess(process.get(), ERROR_PROCESS_ABORTED);
      WaitForSingleObject(process.get(), 5000);
      return {};
    }
    return process;
  }

  bool Command(std::wstring arguments,
               std::optional<std::span<const uint8_t, 32>> key,
               bool allow_owner_exit = false) {
    HANDLE reading = nullptr, writing = nullptr;
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    if (!CreatePipe(&reading, &writing, &security, 0))
      return false;
    Handle input(reading), output(writing);
    if (!SetHandleInformation(output.get(), HANDLE_FLAG_INHERIT, 0))
      return false;
    auto child = Launch(controller_.path, arguments, input.get());
    input.reset();
    if (!child)
      return false;
    bool sent = true;
    if (key) {
      std::array<char, 65> text{};
      constexpr std::string_view digits = "0123456789ABCDEF";
      for (size_t index = 0; index < key->size(); ++index) {
        text[index * 2] = digits[(*key)[index] >> 4];
        text[index * 2 + 1] = digits[(*key)[index] & 15];
      }
      text.back() = '\n';
      DWORD written = 0;
      sent = WriteFile(output.get(), text.data(),
                       static_cast<DWORD>(text.size()), &written, nullptr) &&
             written == text.size();
      SecureZeroMemory(text.data(), text.size());
    }
    output.reset();
    if (WaitForSingleObject(child.get(), controller_timeout_) !=
        WAIT_OBJECT_0) {
      TerminateProcess(child.get(), ERROR_TIMEOUT);
      WaitForSingleObject(child.get(), 5000);
      return false;
    }
    DWORD status = 1;
    return sent && GetExitCodeProcess(child.get(), &status) && status == 0 &&
           (allow_owner_exit || Ready());
  }

  Binary engine_, controller_;
  const ProviderNames names_;
  // Declared before the job so existing scoped kill-on-close fallback runs
  // before releasing this desktop. Normal Stop observes exit before Close.
  PrivateDesktop desktop_;
  Handle engine_file_, controller_file_, job_, process_;
  DWORD pid_ = 0;
  uint64_t birth_ = 0;
  std::wstring owner_;
  struct MountRecord {
    BY_HANDLE_FILE_INFORMATION alias{}, root{};
    std::wstring nt;
    bool normal_unmounted = false, published = false;
  };
  mutable std::map<std::wstring, MountRecord> mounted_;
  UnmountObservation last_unmount_;
  DWORD controller_timeout_ = 60000;
};

inline Provider::Provider(Binary engine, Binary controller, ProviderNames names)
    : engine_(std::move(engine)),
      controller_(std::move(controller)),
      names_(std::move(names)) {}
inline Provider::~Provider() = default;

}  // namespace aven::windows::space_vault

#endif  // CUSTOS_WINDOWS_PROVIDER_H_
