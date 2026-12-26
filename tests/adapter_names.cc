#include <cassert>

#include "../linux/mount_namespace.h"
#include "../windows/include/custos_windows_names.h"

#ifdef _WIN32
#include "../windows/include/custos_windows_provider.h"
#endif

#ifdef NDEBUG
#error The adapter fixture requires assertions.
#endif

int main() {
  using custos::MountNamespace;
  using custos::windows::ProviderNames;
  assert(MountNamespace(nullptr) == "aven-crypto");
  assert(MountNamespace("sample-2") == "sample-2");
  for (auto invalid : {"", "-x", "a,b", "s:p", "a b", "a/b", "x\n",
                       "abcdefghijklmnopqrstuvwxyz1234567"})
    assert(!MountNamespace(invalid));

  auto legacy = ProviderNames::Legacy();
  assert(legacy.valid());
  assert(legacy.volume == L"Aven Private Space");
  assert(legacy.Receiver(L"id") == L"Aven Private Storage id");
  assert(legacy.Pipe(L"id") == L"\\\\.\\pipe\\aven_private_storage_id");
  assert(legacy.environment == L"AVEN_VAULT");
  ProviderNames sample{L"Sample 2", L"Sample Storage", L"sample_pipe",
                       L"SAMPLE"};
  assert(sample.valid());
  assert(sample.Pipe(L"id") == L"\\\\.\\pipe\\sample_pipe_id");
  assert(sample.Receiver(L"id") == L"Sample Storage id");
  auto bad = sample;
  bad.environment = L"x=y";
  assert(!bad.valid());
  bad = sample;
  bad.pipe = L"path\\name";
  assert(!bad.valid());
  bad = sample;
  bad.volume = L"x\"x";
  assert(!bad.valid());
  bad = sample;
  bad.receiver.push_back(0);
  assert(!bad.valid());

#ifdef _WIN32
  using aven::windows::space_vault::Environment;
  assert(Environment(L"id", 1, 2, bad).empty());
  const auto block = Environment(L"id", 1, 2, sample);
  const std::wstring entries(block.begin(), block.end());
  assert(entries.find(L"SAMPLE_OWNER=id") != entries.npos);
  assert(entries.find(L"SAMPLE_PROVIDER_PID=1") != entries.npos);
  assert(entries.find(L"SAMPLE_PROVIDER_BIRTH=2") != entries.npos);
  assert(entries.find(L"AVEN_VAULT_") == entries.npos);
#endif
}
