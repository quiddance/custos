#ifndef CUSTOS_WINDOWS_STORAGE_H_
#define CUSTOS_WINDOWS_STORAGE_H_

#include "custos_windows_client.h"
#include "custos_windows_files.h"

namespace custos::windows {
struct StorageConfiguration {
  std::array<uint8_t, 16> vault{};
  std::wstring control;  // Private, caller-admitted directory; SDK DB is here.
  std::wstring data;     // Backend retirement is confined to this subtree.
  std::wstring alias;
  std::string identity;  // Authenticated inside the mounted filesystem.
  aven::windows::space_vault::Binary engine, controller;
  ProviderNames names = ProviderNames::Legacy();
};

// Worker-confined native backend. It never grants application access, copies a
// dataset, deletes a source, or treats destruction as a successful
// seal.
class Storage {
 public:
  explicit Storage(StorageConfiguration configuration);
  ~Storage();
  Storage(const Storage&) = delete;
  Storage& operator=(const Storage&) = delete;
  BackendCallbacks callbacks();
  const aven::windows::space_vault::Root* mounted() const;
  HANDLE process_handle() const;
  // Borrowed inspection only; the host must hold its existing consumer lease.
  const aven::windows::space_vault::Provider* provider() const;
  bool owns_mount() const;
  bool RelocateClosedAlias(const std::wstring& path);
  // Enforce the existing host retry policy, without a password verifier.
  uint32_t CheckAttempt(double now, uint32_t* wait_seconds);
  bool RecordAttempt(double now,
                     uint32_t (*retry)(uint32_t),
                     uint32_t authentication_result);
  static bool SaveRecoveryKit(const std::wstring& destination,
                              std::span<const std::wstring> forbidden_roots,
                              std::span<const uint8_t> kit,
                              std::vector<uint8_t>& readback);

 private:
  struct State {
    aven::windows::vault_files::Identity data{}, cipher{}, alias{};
    DWORD owner = 0;
    uint64_t birth = 0;
    uint32_t phase = 0;
    std::wstring nt;
    std::array<uint8_t, 16> operation{};
  };
  static uint32_t Call(void*,
                       uint32_t,
                       const uint8_t*,
                       const uint8_t*,
                       size_t,
                       const uint8_t*,
                       size_t,
                       uint8_t*,
                       size_t,
                       size_t*);
  static uint32_t Admit(void*, const uint8_t*, const void*, bool adopt);
  uint32_t Acquire();
  uint32_t Create(std::span<const uint8_t, 32>, std::span<const uint8_t, 16>);
  uint32_t Open(std::span<const uint8_t, 32>, std::span<const uint8_t, 16>);
  uint32_t Seal(std::span<const uint8_t, 16>);
  uint32_t Recover(std::span<const uint8_t, 32>, std::span<const uint8_t, 16>);
  bool ReadState();
  bool WriteState();
  bool CheckRoots() const;
  bool StartOwner();
  bool VerifyIdentity(bool create);
  bool RecordClosed(std::span<const uint8_t, 16>);
  StorageConfiguration config_;
  State state_;
  bool have_state_ = false;
  bool released_ = false;
  uintptr_t preparation_owner_ = 0;
  aven::windows::space_vault::Handle lease_;
  std::unique_ptr<aven::windows::space_vault::Provider> provider_;
  std::optional<aven::windows::space_vault::Root> mounted_;
};
}  // namespace custos::windows
#endif
