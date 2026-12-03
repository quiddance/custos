#ifndef AVEN_CRYPTO_WINDOWS_FILES_H_
#define AVEN_CRYPTO_WINDOWS_FILES_H_

#include "aven_crypto_windows_provider.h"

#include <aclapi.h>
#include <sddl.h>

#include <charconv>
#include <limits>

namespace aven::windows::vault_files {

using space_vault::Handle;
using space_vault::IoPath;

inline std::wstring Join(const std::wstring& root, std::wstring_view child) {
  return root + (root.ends_with(L"\\") ? L"" : L"\\") + std::wstring(child);
}

struct Identity {
  DWORD volume = 0, high = 0, low = 0;
  bool operator==(const Identity&) const = default;
};
inline std::string EncodeIdentity(Identity id) {
  return std::to_string(id.volume) + ":" + std::to_string(id.high) + ":" +
         std::to_string(id.low);
}
inline std::optional<Identity> DecodeIdentity(std::string_view remaining) {
  std::array<DWORD, 3> fields{};
  for (size_t index = 0; index < fields.size(); ++index) {
    const auto separator = remaining.find(':');
    const auto field = remaining.substr(0, separator);
    if (field.empty() || (index < 2) != (separator != remaining.npos))
      return std::nullopt;
    DWORD value = 0;
    for (const char digit : field) {
      if (digit < '0' || digit > '9' ||
          value > (MAXDWORD - static_cast<DWORD>(digit - '0')) / 10)
        return std::nullopt;
      value = value * 10 + static_cast<DWORD>(digit - '0');
    }
    fields[index] = value;
    if (separator != remaining.npos)
      remaining.remove_prefix(separator + 1);
  }
  return Identity{fields[0], fields[1], fields[2]};
}
inline std::optional<Identity> FileIdentity(HANDLE handle) {
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(handle, &info))
    return std::nullopt;
  return Identity{info.dwVolumeSerialNumber, info.nFileIndexHigh,
                  info.nFileIndexLow};
}
inline Handle OpenNode(const std::wstring& path,
                       DWORD access = GENERIC_READ,
                       DWORD share = FILE_SHARE_READ) {
  return Handle(CreateFileW(
      IoPath(path).c_str(), access, share, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
}
inline bool Ordinary(HANDLE handle, bool directory) {
  BY_HANDLE_FILE_INFORMATION info{};
  return GetFileInformationByHandle(handle, &info) &&
         !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
         !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == directory &&
         (directory || info.nNumberOfLinks == 1);
}

inline std::optional<TOKEN_USER> TokenHeader(std::span<const uint8_t> bytes) {
  if (bytes.size() < sizeof(TOKEN_USER))
    return std::nullopt;
  std::array<uint8_t, sizeof(TOKEN_USER)> header{};
  std::ranges::copy(bytes.first<sizeof(TOKEN_USER)>(), header.begin());
  return std::bit_cast<TOKEN_USER>(header);
}

class PrivateSecurity {
 public:
  PrivateSecurity() {
    Handle token;
    HANDLE value = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &value))
      return;
    token.reset(value);
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    std::vector<uint8_t> user(size);
    if (!size ||
        !GetTokenInformation(token.get(), TokenUser, user.data(), size, &size))
      return;
    const auto header = TokenHeader(user);
    LPWSTR sid = nullptr;
    if (!header || !ConvertSidToStringSidW(header->User.Sid, &sid))
      return;
    const std::wstring descriptor =
        L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + std::wstring(sid) + L")";
    LocalFree(sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.c_str(), SDDL_REVISION_1, &descriptor_, nullptr))
      return;
    attributes_.nLength = sizeof(attributes_);
    attributes_.lpSecurityDescriptor = descriptor_;
  }
  ~PrivateSecurity() { LocalFree(descriptor_); }
  PrivateSecurity(const PrivateSecurity&) = delete;
  PrivateSecurity& operator=(const PrivateSecurity&) = delete;
  SECURITY_ATTRIBUTES* attributes() {
    return descriptor_ ? &attributes_ : nullptr;
  }
  bool Apply(HANDLE handle, bool sealed = false) {
    return ApplyPolicy(handle, sealed, false);
  }
  bool AllowClosedStubRemoval(HANDLE handle) {
    return ApplyPolicy(handle, true, true);
  }

 private:
  bool ApplyPolicy(HANDLE handle, bool sealed, bool closed_stub_removal) {
    if (!descriptor_)
      return false;
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    if (!GetSecurityDescriptorDacl(descriptor_, &present, &acl, &defaulted) ||
        !present || !acl)
      return false;
    if (!sealed)
      return SetSecurityInfo(handle, SE_FILE_OBJECT,
                             DACL_SECURITY_INFORMATION |
                                 PROTECTED_DACL_SECURITY_INFORMATION,
                             nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
    // A sealed empty mountpoint permits traversal/read but cannot become a
    // plaintext application directory. Its owner may restore this DACL to mount.
    std::vector<uint8_t> copy(acl->AclSize);
    // The Windows-created descriptor owns this valid ACL until Apply returns;
    // AclSize is the API's checked allocation size, bounded by its USHORT.
#if defined(UNSAFE_BUFFERS)
    const auto source = UNSAFE_BUFFERS(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(acl), copy.size()));
#else
    const auto source = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(acl), copy.size());
#endif
    std::ranges::copy(source, copy.begin());
    auto* restricted = reinterpret_cast<PACL>(copy.data());
    for (DWORD index = 0; index < restricted->AceCount; ++index) {
      void* entry = nullptr;
      if (!GetAce(restricted, index, &entry) ||
          static_cast<ACE_HEADER*>(entry)->AceType != ACCESS_ALLOWED_ACE_TYPE)
        return false;
      static_cast<ACCESS_ALLOWED_ACE*>(entry)->Mask =
          FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | READ_CONTROL | WRITE_DAC |
          FILE_WRITE_ATTRIBUTES | (closed_stub_removal ? DELETE : 0);
    }
    return SetSecurityInfo(
               handle, SE_FILE_OBJECT,
               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
               nullptr, nullptr, restricted, nullptr) == ERROR_SUCCESS;
  }

 private:
  PSECURITY_DESCRIPTOR descriptor_ = nullptr;
  SECURITY_ATTRIBUTES attributes_{};
};

inline bool PrivateACL(HANDLE file) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  PACL acl = nullptr;
  if (GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                      nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS)
    return false;
  Handle token;
  HANDLE raw = nullptr;
  bool accepted = false;
  DWORD size = 0;
  if (acl && acl->AceCount &&
      OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) {
    token.reset(raw);
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    std::vector<uint8_t> user(size);
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> system{};
    DWORD system_size = static_cast<DWORD>(system.size());
    if (size &&
        GetTokenInformation(token.get(), TokenUser, user.data(), size, &size) &&
        CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                           &system_size)) {
      const auto user_header = TokenHeader(user);
      if (!user_header) {
        LocalFree(descriptor);
        return false;
      }
      auto* const sid = user_header->User.Sid;
      bool user_allowed = false;
      accepted = true;
      for (DWORD index = 0; index < acl->AceCount; ++index) {
        void* entry = nullptr;
        if (!GetAce(acl, index, &entry)) {
          accepted = false;
          break;
        }
        auto* header = static_cast<ACE_HEADER*>(entry);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE)
          continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
          accepted = false;
          break;
        }
        const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        auto* const recipient =
            reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
        if (!IsValidSid(recipient) || (!EqualSid(recipient, sid) &&
                                       !EqualSid(recipient, system.data()))) {
          accepted = false;
          break;
        }
        user_allowed |= EqualSid(recipient, sid) != FALSE;
      }
      accepted &= user_allowed;
    }
  }
  LocalFree(descriptor);
  return accepted;
}

struct PreparationCommandHistory {
  enum class Phase { kUnknown, kNoCommand, kOwnerIntent };
  Phase phase = Phase::kUnknown;
  DWORD pid = 0;
  uint64_t birth = 0;
};
inline bool RecordedOwnerStopped(DWORD pid, uint64_t birth) {
  if (!pid || !birth)
    return false;
  Handle process(
      OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
  if (!process)
    return GetLastError() == ERROR_INVALID_PARAMETER;
  const auto actual_birth = space_vault::Birth(process.get());
  if (!actual_birth || GetProcessId(process.get()) != pid)
    return false;
  return actual_birth != birth ||
         WaitForSingleObject(process.get(), 0) == WAIT_OBJECT_0;
}
inline std::optional<uint64_t> UnsignedDecimal(std::string_view text) {
  if (text.empty() || text.size() > 20 ||
      (text.size() > 1 && text.front() == '0'))
    return std::nullopt;
  uint64_t value = 0;
  for (const char digit : text) {
    if (digit < '0' || digit > '9')
      return std::nullopt;
    const auto component = static_cast<uint64_t>(digit - '0');
    if (value > (std::numeric_limits<uint64_t>::max() - component) / 10)
      return std::nullopt;
    value = value * 10 + component;
  }
  return value;
}

// Classification only: no files/tags/ACLs are changed and no deletion receipt
// is inferred. The original dataset remains authoritative at its original
// inode.
inline bool UnpublishedPreparationIsInert(const std::wstring& original,
                                          Identity original_id,
                                          const std::wstring& container,
                                          Identity container_id,
                                          const std::wstring& temporary,
                                          Identity temporary_id,
                                          const std::wstring& moved_source,
                                          const std::wstring& canonical_nt,
                                          const std::wstring& temporary_nt,
                                          PreparationCommandHistory commands) {
  using Phase = PreparationCommandHistory::Phase;
  if ((commands.phase != Phase::kNoCommand &&
       commands.phase != Phase::kOwnerIntent) ||
      (commands.phase == Phase::kNoCommand &&
       (commands.pid || commands.birth || !canonical_nt.empty() ||
        !temporary_nt.empty())) ||
      (commands.phase == Phase::kOwnerIntent &&
       !RecordedOwnerStopped(commands.pid, commands.birth)))
    return false;
  if (!original_id.volume || !container_id.volume || !temporary_id.volume ||
      !space_vault::PlainDirectory(original, false) ||
      !space_vault::PlainDirectory(container, false) ||
      !space_vault::AbsolutePath(temporary) ||
      !space_vault::AbsolutePath(moved_source))
    return false;
  const auto access = FILE_READ_ATTRIBUTES | READ_CONTROL;
  auto source = OpenNode(original, access, FILE_SHARE_READ | FILE_SHARE_WRITE);
  auto storage =
      OpenNode(container, access, FILE_SHARE_READ | FILE_SHARE_WRITE);
  auto stub = OpenNode(temporary, access, FILE_SHARE_READ | FILE_SHARE_WRITE);
  const auto source_id = source ? FileIdentity(source.get()) : std::nullopt;
  const auto storage_id = storage ? FileIdentity(storage.get()) : std::nullopt;
  const auto stub_id = stub ? FileIdentity(stub.get()) : std::nullopt;
  BY_HANDLE_FILE_INFORMATION info{};
  if (!source_id || *source_id != original_id || !storage_id ||
      *storage_id != container_id || !stub_id || *stub_id != temporary_id ||
      !Ordinary(source.get(), true) || !Ordinary(storage.get(), true) ||
      !PrivateACL(source.get()) || !PrivateACL(storage.get()) ||
      !PrivateACL(stub.get()) ||
      !GetFileInformationByHandle(stub.get(), &info) ||
      !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
    return false;
  auto moved = OpenNode(moved_source, FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
  const DWORD missing = moved ? ERROR_SUCCESS : GetLastError();
  if (moved ||
      (missing != ERROR_FILE_NOT_FOUND && missing != ERROR_PATH_NOT_FOUND))
    return false;
  std::set<std::wstring> roots;
  for (const auto& nt : {canonical_nt, temporary_nt}) {
    if (!nt.empty()) {
      if (!space_vault::VirtualRoot(nt))
        return false;
      roots.insert(nt);
    }
  }
  if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
    if (commands.phase == Phase::kNoCommand)
      return false;
    const auto target = space_vault::MountTarget(stub.get());
    if (!target || !target->starts_with(L"\\??\\Volume{"))
      return false;
    const auto actual_nt = L"\\Device\\" + target->substr(4);
    if (!space_vault::VirtualRoot(actual_nt))
      return false;
    if (!temporary_nt.empty() &&
        CompareStringOrdinal(
            actual_nt.data(), static_cast<int>(actual_nt.size()),
            temporary_nt.data(), static_cast<int>(temporary_nt.size()),
            TRUE) != CSTR_EQUAL)
      return false;
    roots.insert(actual_nt);
  }
  for (const auto& nt : roots) {
    const auto path = space_vault::VirtualRoot(nt);
    Handle live(CreateFileW(
        path->c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    const DWORD error = live ? ERROR_SUCCESS : GetLastError();
    if (live ||
        (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND &&
         error != ERROR_NO_SUCH_DEVICE && error != ERROR_DEVICE_NOT_CONNECTED))
      return false;
  }
  return true;
}

inline bool Directory(const std::wstring& path) {
  PrivateSecurity security;
  if (!security.attributes() ||
      !CreateDirectoryW(IoPath(path).c_str(), security.attributes()))
    return false;
  auto file = OpenNode(path, READ_CONTROL | WRITE_DAC);
  return file && Ordinary(file.get(), true) && PrivateACL(file.get());
}
inline std::optional<std::vector<uint8_t>> Read(const std::wstring& path,
                                                size_t maximum) {
  auto file = OpenNode(path);
  LARGE_INTEGER length{};
  if (!file || !Ordinary(file.get(), false) ||
      !GetFileSizeEx(file.get(), &length) || length.QuadPart < 0 ||
      uint64_t(length.QuadPart) > maximum ||
      maximum > std::numeric_limits<DWORD>::max())
    return std::nullopt;
  std::vector<uint8_t> bytes(static_cast<size_t>(length.QuadPart));
  DWORD read = 0;
  if (!ReadFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()),
                &read, nullptr) ||
      read != bytes.size())
    return std::nullopt;
  return bytes;
}
inline bool WriteNew(const std::wstring& path, std::span<const uint8_t> bytes) {
  PrivateSecurity security;
  if (!security.attributes() || bytes.size() > MAXDWORD)
    return false;
  Handle file(CreateFileW(IoPath(path).c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                          security.attributes(), CREATE_NEW,
                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                          nullptr));
  DWORD count = 0;
  return file && Ordinary(file.get(), false) &&
         WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()),
                   &count, nullptr) &&
         count == bytes.size() && FlushFileBuffers(file.get());
}
inline bool WriteNew(const std::wstring& path, std::string_view text) {
  return WriteNew(path, std::span(reinterpret_cast<const uint8_t*>(text.data()),
                                  text.size()));
}
inline bool Replace(const std::wstring& path, std::string_view text) {
  const auto temporary = path + L".pending";
  if (!WriteNew(temporary, text))
    return false;
  if (MoveFileExW(IoPath(temporary).c_str(), IoPath(path).c_str(),
                  MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    return true;
  DeleteFileW(IoPath(temporary).c_str());
  return false;
}

using Digest = std::array<uint8_t, 32>;
inline std::optional<Digest> HashHandle(HANDLE file) {
  LARGE_INTEGER length{};
  if (!file || !Ordinary(file, false) || !GetFileSizeEx(file, &length) ||
      length.QuadPart < 0)
    return std::nullopt;
  LARGE_INTEGER beginning{};
  if (!SetFilePointerEx(file, beginning, nullptr, FILE_BEGIN))
    return std::nullopt;
  space_vault::NativeHashAlgorithm provider;
  BCRYPT_HASH_HANDLE hash = nullptr;
  if (BCryptOpenAlgorithmProvider(&provider.value, BCRYPT_SHA256_ALGORITHM,
                                  nullptr, 0) < 0 ||
      BCryptCreateHash(provider.value, &hash, nullptr, 0, nullptr, 0, 0) < 0)
    return std::nullopt;
  std::array<uint8_t, 131072> buffer{};
  DWORD count = 0;
  uint64_t total = 0;
  bool valid = true;
  do {
    valid = ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                     &count, nullptr) &&
            BCryptHashData(hash, buffer.data(), count, 0) >= 0;
    total += count;
  } while (valid && count);
  SecureZeroMemory(buffer.data(), buffer.size());
  Digest result{};
  valid = valid && total == uint64_t(length.QuadPart) &&
          BCryptFinishHash(hash, result.data(),
                           static_cast<ULONG>(result.size()), 0) >= 0;
  BCryptDestroyHash(hash);
  return valid ? std::optional(result) : std::nullopt;
}

inline std::optional<Digest> Hash(const std::wstring& path) {
  auto file = OpenNode(path);
  return file ? HashHandle(file.get()) : std::nullopt;
}

inline std::optional<std::string> ReferenceIdentity(HANDLE file) {
  FILE_ID_INFO id{};
  FILE_BASIC_INFO basic{};
  if (!GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) ||
      !GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic)))
    return std::nullopt;
  std::string result = "windows:" + std::to_string(id.VolumeSerialNumber) +
                       ":" + std::to_string(basic.CreationTime.QuadPart) + ":";
  constexpr std::string_view hex = "0123456789abcdef";
  for (const auto byte : id.FileId.Identifier) {
    result.push_back(hex[byte >> 4]);
    result.push_back(hex[byte & 15]);
  }
  return result;
}

struct Entry {
  Identity identity;
  std::string reference_identity;
  DWORD attributes = 0;
  FILETIME created{}, modified{};
  std::map<std::wstring, Digest> streams;
};
using Tree = std::map<std::wstring, Entry>;
inline bool Leaf(std::wstring_view value) {
  return !value.empty() && value != L"." && value != L".." &&
         value.find_first_of(L"\\/:\r\n") == value.npos;
}
struct TreeObservation {
  std::string_view stage = "not-started";
  size_t ordinal = 0;
  DWORD error = ERROR_SUCCESS;
  size_t tag = 0, relative_units = 0;

  void Record(std::string_view value,
              size_t row,
              const std::wstring& relative,
              DWORD code = ERROR_SUCCESS) {
    stage = value;
    ordinal = row;
    error = code;
    tag = std::hash<std::wstring>{}(relative);
    relative_units = relative.size();
  }
};
inline bool SnapshotInto(const std::wstring& root,
                         const std::wstring& relative,
                         Tree& result,
                         unsigned depth,
                         DWORD share = FILE_SHARE_READ,
                         TreeObservation* observation = nullptr) {
  const auto failed = [&](std::string_view stage, DWORD error = ERROR_SUCCESS) {
    if (observation)
      observation->Record(stage, result.size(), relative, error);
    return false;
  };
  if (depth > 128 || result.size() > 1000000)
    return failed("limit");
  const auto path = relative.empty() ? root : Join(root, relative);
  auto file = OpenNode(path, GENERIC_READ, share);
  if (!file)
    return failed("open-node", GetLastError());
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(file.get(), &info))
    return failed("file-information", GetLastError());
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
      (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
       info.nNumberOfLinks != 1))
    return failed("node-kind-or-links");
  Entry entry;
  entry.identity = {info.dwVolumeSerialNumber, info.nFileIndexHigh,
                    info.nFileIndexLow};
  const auto reference = ReferenceIdentity(file.get());
  if (!reference)
    return failed("reference-identity", GetLastError());
  entry.reference_identity = *reference;
  entry.attributes = info.dwFileAttributes;
  entry.created = info.ftCreationTime;
  entry.modified = info.ftLastWriteTime;
  WIN32_FIND_STREAM_DATA stream{};
  HANDLE enumeration = FindFirstStreamW(IoPath(path).c_str(),
                                        FindStreamInfoStandard, &stream, 0);
  if (enumeration != INVALID_HANDLE_VALUE) {
    bool valid = true;
    do {
      const std::wstring name(stream.cStreamName);
      if (entry.streams.size() >= 64 || !name.starts_with(L":") ||
          !name.ends_with(L":$DATA") ||
          name.find_first_of(L"\\/\r\n") != name.npos ||
          (name != L"::$DATA" &&
           (name.size() <= 7 || name.substr(1, name.size() - 7).find(L':') !=
                                    std::wstring::npos)) ||
          ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
           name != L"::$DATA")) {
        failed("stream-validation");
        valid = false;
        break;
      }
      if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        auto stream_file = OpenNode(path + (name == L"::$DATA" ? L"" : name));
        if (!stream_file) {
          failed("stream-open", GetLastError());
          valid = false;
          break;
        }
        const auto digest = HashHandle(stream_file.get());
        if (!digest) {
          failed("stream-hash");
          valid = false;
          break;
        }
        entry.streams.emplace(name, *digest);
      }
    } while (FindNextStreamW(enumeration, &stream));
    const DWORD terminal = GetLastError();
    FindClose(enumeration);
    if (!valid)
      return false;
    if (terminal != ERROR_HANDLE_EOF)
      return failed("next-stream", terminal);
  } else {
    const DWORD error = GetLastError();
    if (error != ERROR_HANDLE_EOF)
      return failed("first-stream", error);
  }
  const bool directory = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
  if (!directory && !entry.streams.contains(L"::$DATA"))
    return failed("default-stream");
  result.emplace(relative, std::move(entry));
  if (!directory)
    return true;
  WIN32_FIND_DATAW child{};
  HANDLE search = FindFirstFileW(IoPath(Join(path, L"*")).c_str(), &child);
  if (search == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || failed("first-child", error);
  }
  bool valid = true;
  do {
    const std::wstring name(child.cFileName);
    if (name == L"." || name == L"..")
      continue;
    if (!Leaf(name)) {
      failed("child-name");
      valid = false;
      break;
    }
    if (!SnapshotInto(root, relative.empty() ? name : relative + L"\\" + name,
                      result, depth + 1, share, observation)) {
      valid = false;
      break;
    }
  } while (FindNextFileW(search, &child));
  const DWORD terminal = GetLastError();
  FindClose(search);
  if (!valid)
    return false;
  return terminal == ERROR_NO_MORE_FILES || failed("next-child", terminal);
}
inline std::optional<Tree> Snapshot(const std::wstring& path,
                                    DWORD share = FILE_SHARE_READ,
                                    TreeObservation* observation = nullptr) {
  if (observation)
    *observation = {};
  Tree result;
  if (!SnapshotInto(path, L"", result, 0, share, observation))
    return std::nullopt;
  if (observation)
    observation->stage = "complete";
  return std::optional(std::move(result));
}
inline bool SameContents(const Tree& left,
                         const Tree& right,
                         bool identities = false,
                         TreeObservation* observation = nullptr) {
  if (observation)
    *observation = {};
  if (left.size() != right.size()) {
    if (observation) {
      size_t ordinal = 0;
      for (const auto& [name, entry] : left) {
        if (!right.contains(name)) {
          observation->Record("missing", ordinal, name);
          return false;
        }
        ++ordinal;
      }
      ordinal = 0;
      for (const auto& [name, entry] : right) {
        if (!left.contains(name)) {
          observation->Record("unexpected", ordinal, name);
          return false;
        }
        ++ordinal;
      }
      observation->stage = "size";
    }
    return false;
  }
  size_t ordinal = 0;
  for (const auto& [name, entry] : left) {
    const auto found = right.find(name);
    std::string_view reason;
    if (found == right.end())
      reason = "missing";
    else if (entry.streams != found->second.streams)
      reason = "streams";
    else if (!!(entry.attributes & FILE_ATTRIBUTE_DIRECTORY) !=
             !!(found->second.attributes & FILE_ATTRIBUTE_DIRECTORY))
      reason = "kind";
    else if (identities && entry.identity != found->second.identity)
      reason = "identity";
    if (!reason.empty()) {
      if (observation)
        observation->Record(reason, ordinal, name);
      return false;
    }
    ++ordinal;
  }
  if (observation)
    observation->stage = "complete";
  return true;
}

inline bool Empty(const std::wstring& path) {
  auto file = OpenNode(path);
  if (!file || !Ordinary(file.get(), true))
    return false;
  WIN32_FIND_DATAW entry{};
  HANDLE search = FindFirstFileW(IoPath(Join(path, L"*")).c_str(), &entry);
  if (search == INVALID_HANDLE_VALUE)
    return GetLastError() == ERROR_FILE_NOT_FOUND;
  bool empty = true;
  do {
    if (!space_vault::TextEquals(entry.cFileName, L".") &&
        !space_vault::TextEquals(entry.cFileName, L"..")) {
      empty = false;
      break;
    }
  } while (FindNextFileW(search, &entry));
  const DWORD terminal = GetLastError();
  FindClose(search);
  return empty && terminal == ERROR_NO_MORE_FILES;
}
struct CopyObservation {
  std::string_view stage = "not-started";
  size_t ordinal = 0;
  DWORD error = ERROR_SUCCESS;
  TreeObservation detail;
};
inline bool Copy(const std::wstring& source,
                 const std::wstring& destination,
                 const Tree& expected,
                 const std::set<std::wstring>& omitted = {},
                 CopyObservation* observation = nullptr) {
  if (observation)
    *observation = {};
  const auto failed = [&](std::string_view stage, size_t ordinal = 0,
                          DWORD error = ERROR_SUCCESS) {
    if (observation) {
      observation->stage = stage;
      observation->ordinal = ordinal;
      observation->error = error;
    }
    return false;
  };
  TreeObservation before_observation;
  auto before = Snapshot(source, FILE_SHARE_READ,
                         observation ? &before_observation : nullptr);
  if (before) {
    for (const auto& name : omitted)
      before->erase(name);
  }
  if (!before) {
    if (observation)
      observation->detail = before_observation;
    return failed("before-snapshot", 0, before_observation.error);
  }
  if (!SameContents(expected, *before, true,
                    observation ? &observation->detail : nullptr))
    return failed("before-contents");
  if (!Empty(destination))
    return failed("destination-empty");
  PrivateSecurity security;
  size_t ordinal = 0;
  for (const auto& [name, entry] : expected) {
    const size_t row = ordinal++;
    if (name.empty())
      continue;
    const auto from = Join(source, name), to = Join(destination, name);
    const bool directory = entry.attributes & FILE_ATTRIBUTE_DIRECTORY;
    if (directory) {
      if (!Directory(to))
        return failed("create-directory", row);
    } else if (!CopyFileExW(IoPath(from).c_str(), IoPath(to).c_str(), nullptr,
                            nullptr, nullptr, COPY_FILE_FAIL_IF_EXISTS)) {
      return failed("copy-file", row, GetLastError());
    }
    auto file = OpenNode(to, READ_CONTROL | WRITE_DAC | FILE_WRITE_ATTRIBUTES);
    if (!file)
      return failed("open-target", row, GetLastError());
    if (!Ordinary(file.get(), directory))
      return failed("target-kind", row);
    if (!security.Apply(file.get()))
      return failed("target-acl", row);
    if (!SetFileTime(file.get(), &entry.created, nullptr, &entry.modified))
      return failed("target-attributes", row, GetLastError());
  }
  ordinal = expected.size();
  for (auto item = expected.rbegin(); item != expected.rend(); ++item) {
    const size_t row = --ordinal;
    if (!(item->second.attributes & FILE_ATTRIBUTE_DIRECTORY))
      continue;
    auto directory = OpenNode(
        item->first.empty() ? destination : Join(destination, item->first),
        FILE_WRITE_ATTRIBUTES);
    if (!directory)
      return failed("open-directory-attributes", row, GetLastError());
    if (!SetFileTime(directory.get(), &item->second.created, nullptr,
                     &item->second.modified))
      return failed("directory-attributes", row, GetLastError());
  }
  TreeObservation source_observation, copied_observation;
  auto source_after = Snapshot(source, FILE_SHARE_READ,
                               observation ? &source_observation : nullptr);
  auto copied = Snapshot(destination, FILE_SHARE_READ,
                         observation ? &copied_observation : nullptr);
  if (source_after) {
    for (const auto& name : omitted)
      source_after->erase(name);
  }
  if (!source_after) {
    if (observation)
      observation->detail = source_observation;
    return failed("source-after-snapshot", 0, source_observation.error);
  }
  if (!copied) {
    if (observation)
      observation->detail = copied_observation;
    return failed("copy-after-snapshot", 0, copied_observation.error);
  }
  if (!SameContents(expected, *source_after, true,
                    observation ? &observation->detail : nullptr))
    return failed("source-after-contents");
  if (!SameContents(expected, *copied, false,
                    observation ? &observation->detail : nullptr))
    return failed("copy-after-contents");
  if (observation)
    observation->stage = "complete";
  return true;
}

// Sharing is per stream on Windows. The temporary file DACL prevents NEW data
// writers/ADS creation; held stream handles exclude existing ordinary writers.
// The primary handle also denies foreign delete/rename for the whole interval.
class RetirementBarrier {
 public:
  ~RetirementBarrier();
  RetirementBarrier();
  RetirementBarrier(const RetirementBarrier&) = delete;
  RetirementBarrier& operator=(const RetirementBarrier&) = delete;
  bool Lock(const std::wstring& path, const Entry& expected) {
    file_ = OpenNode(path,
                     GENERIC_READ | DELETE | READ_CONTROL | WRITE_DAC |
                         FILE_WRITE_ATTRIBUTES,
                     FILE_SHARE_READ);
    const auto id = file_ ? FileIdentity(file_.get()) : std::nullopt;
    if (!id || *id != expected.identity ||
        !Ordinary(file_.get(),
                  expected.attributes & FILE_ATTRIBUTE_DIRECTORY) ||
        !GetFileInformationByHandleEx(file_.get(), FileBasicInfo, &basic_,
                                      sizeof(basic_)))
      return false;
    PACL original_acl = nullptr;
    DWORD revision = 0;
    if (GetSecurityInfo(file_.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, &original_acl, nullptr,
                        &original_) != ERROR_SUCCESS ||
        !original_acl ||
        !GetSecurityDescriptorControl(original_, &control_, &revision))
      return false;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> world{};
    DWORD sid_size = static_cast<DWORD>(world.size());
    if (!CreateWellKnownSid(WinWorldSid, nullptr, world.data(), &sid_size))
      return false;
    const DWORD size = original_acl->AclSize +
                       static_cast<DWORD>(sizeof(ACCESS_DENIED_ACE)) -
                       static_cast<DWORD>(sizeof(DWORD)) + sid_size;
    if (size > MAXWORD)
      return false;
    std::vector<uint8_t> storage(size);
    auto* acl = reinterpret_cast<PACL>(storage.data());
    const DWORD acl_revision =
        std::max<DWORD>(ACL_REVISION, original_acl->AclRevision);
    if (!InitializeAcl(acl, size, acl_revision) ||
        !AddAccessDeniedAce(acl, acl_revision,
                            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA,
                            world.data()))
      return false;
    for (DWORD index = 0; index < original_acl->AceCount; ++index) {
      void* entry = nullptr;
      if (!GetAce(original_acl, index, &entry) ||
          !AddAce(acl, acl_revision, MAXDWORD, entry,
                  static_cast<ACE_HEADER*>(entry)->AceSize))
        return false;
    }
    const DWORD error = SetSecurityInfo(
        file_.get(), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    if (error != ERROR_SUCCESS) {
      SetLastError(error);
      return false;
    }
    protected_ = true;
    return true;
  }
  HANDLE get() const { return file_.get(); }
  bool Dispose() {
    if (basic_.FileAttributes & FILE_ATTRIBUTE_READONLY) {
      FILE_BASIC_INFO current{};
      if (!GetFileInformationByHandleEx(file_.get(), FileBasicInfo, &current,
                                        sizeof(current)))
        return false;
      current.FileAttributes &= ~FILE_ATTRIBUTE_READONLY;
      if (!current.FileAttributes)
        current.FileAttributes = FILE_ATTRIBUTE_NORMAL;
      if (!SetFileInformationByHandle(file_.get(), FileBasicInfo, &current,
                                      sizeof(current)))
        return false;
      attributes_changed_ = true;
    }
    FILE_DISPOSITION_INFO disposition{TRUE};
    if (!SetFileInformationByHandle(file_.get(), FileDispositionInfo,
                                    &disposition, sizeof(disposition)))
      return false;
    disposed_ = true;
    return true;
  }
  bool Restore() {
    if (disposed_)
      return true;
    bool restored = true;
    DWORD restore_error = ERROR_SUCCESS;
    if (attributes_changed_) {
      FILE_BASIC_INFO current{};
      restored = GetFileInformationByHandleEx(file_.get(), FileBasicInfo,
                                              &current, sizeof(current));
      if (restored) {
        current.FileAttributes |= FILE_ATTRIBUTE_READONLY;
        restored = SetFileInformationByHandle(file_.get(), FileBasicInfo,
                                              &current, sizeof(current));
      }
      if (restored)
        attributes_changed_ = false;
      else
        restore_error = GetLastError();
    }
    if (protected_) {
      // SetSecurityInfo imposes automatic inheritance and can normalize ACE
      // flags. Restore the exact saved descriptor by handle instead; its DACL
      // control/protection and ACE flags are part of the source state.
      const bool applied = SetKernelObjectSecurity(
          file_.get(),
          DACL_SECURITY_INFORMATION |
              (control_ & SE_DACL_PROTECTED
                   ? PROTECTED_DACL_SECURITY_INFORMATION
                   : UNPROTECTED_DACL_SECURITY_INFORMATION),
          original_);
      const DWORD error = applied ? ERROR_SUCCESS : GetLastError();
      if (error == ERROR_SUCCESS)
        protected_ = false;
      else {
        restore_error = error;
        restored = false;
      }
    }
    if (!restored)
      SetLastError(restore_error ? restore_error : ERROR_GEN_FAILURE);
    return restored;
  }

 private:
  Handle file_;
  PSECURITY_DESCRIPTOR original_ = nullptr;
  SECURITY_DESCRIPTOR_CONTROL control_ = 0;
  FILE_BASIC_INFO basic_{};
  bool protected_ = false, attributes_changed_ = false, disposed_ = false;
};

inline RetirementBarrier::RetirementBarrier() = default;
inline RetirementBarrier::~RetirementBarrier() {
  Restore();
  LocalFree(original_);
}

inline std::optional<std::set<std::wstring>> StreamNames(HANDLE file) {
  // The handle route remains anchored while the primary DELETE access is held.
  std::vector<uint8_t> storage(65536);
  for (;;) {
    SetLastError(ERROR_SUCCESS);
    const bool read =
        GetFileInformationByHandleEx(file, FileStreamInfo, storage.data(),
                                     static_cast<DWORD>(storage.size()));
    const DWORD error = GetLastError();
    if (error == ERROR_HANDLE_EOF)
      return std::set<std::wstring>{};
    if (read)
      break;
    if ((error != ERROR_MORE_DATA && error != ERROR_INSUFFICIENT_BUFFER) ||
        storage.size() >= 1024 * 1024)
      return std::nullopt;
    storage.resize(storage.size() * 2);
  }
  std::set<std::wstring> result;
  size_t offset = 0;
  for (;;) {
    constexpr size_t prefix = offsetof(FILE_STREAM_INFO, StreamName);
    if (offset > storage.size() - prefix)
      return std::nullopt;
    struct StreamHeader {
      DWORD next, name_length;
      LARGE_INTEGER size, allocation;
    };
    static_assert(sizeof(StreamHeader) == prefix);
    std::array<uint8_t, prefix> header{};
    std::ranges::copy(std::span(storage).subspan(offset, prefix),
                      header.begin());
    const auto row = std::bit_cast<StreamHeader>(header);
    if ((row.name_length & 1) ||
        row.name_length > storage.size() - offset - prefix ||
        result.size() >= 64)
      return std::nullopt;
    std::wstring name = L"::$DATA";
    if (row.name_length) {
      const auto text =
          std::span(storage).subspan(offset + prefix, row.name_length);
      name.resize(row.name_length / sizeof(wchar_t));
      for (size_t index = 0; index < name.size(); ++index)
        name[index] = static_cast<wchar_t>(
            uint16_t(text[index * 2]) | (uint16_t(text[index * 2 + 1]) << 8));
    }

    if (!name.starts_with(L":") || !name.ends_with(L":$DATA") ||
        name.find_first_of(L"\\/\r\n") != name.npos ||
        !result.insert(std::move(name)).second)
      return std::nullopt;
    if (!row.next)
      return result;
    if (row.next < prefix || row.next & 7 || row.next > storage.size() - offset)
      return std::nullopt;
    offset += row.next;
  }
}

struct RetirementObservation {
  DWORD error = 0, restore_error = 0;
};

// Retirement accepts only remaining items from the independently re-read
// receipt. The per-item barrier closes the gap after the initial tree check.
inline bool Retire(const std::wstring& root,
                   const Tree& expected,
                   RetirementObservation* observation = nullptr) {
  if (observation)
    *observation = {};
  auto actual = Snapshot(root);
  if (!actual)
    return false;
  for (const auto& [name, entry] : *actual) {
    const auto known = expected.find(name);
    if (known == expected.end() || known->second.identity != entry.identity ||
        known->second.streams != entry.streams)
      return false;
  }
  for (auto item = actual->rbegin(); item != actual->rend(); ++item) {
    const auto path = item->first.empty() ? root : Join(root, item->first);
    const auto& receipt = expected.at(item->first);
    RetirementBarrier barrier;
    const auto failed = [&] {
      const DWORD error = GetLastError();
      const bool restored = barrier.Restore();
      if (observation) {
        observation->error = error;
        observation->restore_error = restored ? ERROR_SUCCESS : GetLastError();
      }
      if (restored)
        SetLastError(error);
      return false;
    };
    if (!barrier.Lock(path, receipt))
      return failed();
    const auto names = StreamNames(barrier.get());
    if (!names || names->size() != receipt.streams.size())
      return failed();
    std::vector<Handle> streams;
    for (const auto& [name, digest] : receipt.streams) {
      if (!names->contains(name))
        return failed();
      HANDLE stream = barrier.get();
      if (name != L"::$DATA") {
        streams.push_back(OpenNode(path + name, GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_DELETE));
        stream = streams.back().get();
        if (!streams.back())
          return failed();
      }
      const auto hash = HashHandle(stream);
      if (!hash || *hash != digest)
        return failed();
    }
    // Data writes/new streams are still denied by the held file's DACL;
    // existing named streams stay guarded until disposition is set.
    const auto final_names = StreamNames(barrier.get());
    if (!final_names || *final_names != *names || !barrier.Dispose())
      return failed();
  }
  return true;
}

}  // namespace aven::windows::vault_files

#endif  // AVEN_CRYPTO_WINDOWS_FILES_H_
