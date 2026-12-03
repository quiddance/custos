#include "custos_windows_client.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

#if defined(NDEBUG)
#error The binding fixture requires active assertions.
#endif

using namespace custos::windows;
namespace {
struct Fixture {
  std::array<uint8_t, 32> key{};
  bool acquired = false, created = false, mounted = false;
  bool busy = false, fail_open = false;
  int creates = 0, opens = 0, recoveries = 0, releases = 0;
  Client* reenter = nullptr;
  uint32_t reentry_result = CUSTOS_OK;
  static uint32_t Call(void* context,
                       uint32_t operation,
                       const uint8_t*,
                       const uint8_t*,
                       size_t,
                       const uint8_t* key,
                       size_t key_len,
                       uint8_t* out,
                       size_t capacity,
                       size_t* written) {
    auto& f = *static_cast<Fixture*>(context);
    *written = 0;
    switch (operation) {
      case CUSTOS_BACKEND_ACQUIRE:
        if (f.acquired)
          return CUSTOS_BUSY;
        f.acquired = true;
        return CUSTOS_OK;
      case CUSTOS_BACKEND_RELEASE:
        f.acquired = false;
        ++f.releases;
        return CUSTOS_OK;
      case CUSTOS_BACKEND_CREATE:
        if (f.created || key_len != f.key.size())
          return CUSTOS_IDENTITY_ERROR;
        std::copy_n(key, f.key.size(), f.key.begin());
        f.created = true;
        ++f.creates;
        return CUSTOS_OK;
      case CUSTOS_BACKEND_OPEN:
      case CUSTOS_BACKEND_RECOVER:
        if (!f.created || key_len != f.key.size() ||
            std::memcmp(key, f.key.data(), f.key.size()))
          return CUSTOS_IDENTITY_ERROR;
        if (operation == CUSTOS_BACKEND_RECOVER) {
          ++f.recoveries;
          f.mounted = false;
          return CUSTOS_OK;
        }
        ++f.opens;
        f.mounted = true;
        if (f.reenter) {
          Buffer ignored;
          f.reentry_result =
              f.reenter->Command(CUSTOS_BEGIN_LOCK, {}, {}, ignored);
        }
        if (f.fail_open)
          return CUSTOS_ADAPTER_ERROR;
        {
#if defined(_WIN32)
          constexpr char path[] = "C:\\fixture-only\\verified";
#else
          constexpr char path[] = "/fixture-only/verified";
#endif
          if (capacity < sizeof(path) - 1)
            return CUSTOS_INVALID;
          std::memcpy(out, path, sizeof(path) - 1);
          *written = sizeof(path) - 1;
        }
        return CUSTOS_OK;
      case CUSTOS_BACKEND_SEAL:
        if (f.busy)
          return CUSTOS_BUSY;
        f.mounted = false;
        return CUSTOS_OK;
      default:
        return CUSTOS_UNAVAILABLE;
    }
  }
};
}  // namespace

int main(int argc, char** argv) {
  assert(argc == 2);
  const std::filesystem::path root(argv[1]);
  assert(root.is_absolute() && !std::filesystem::exists(root));
  assert(std::filesystem::create_directory(root));
  const auto journal = (root / "binding.sqlite").string();
  std::array<uint8_t, 16> id{};
  assert(ParseVaultId("00112233-4455-6677-8899-aabbccddeeff", id));
  const std::array<uint8_t, 16> expected{0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                         0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                         0xcc, 0xdd, 0xee, 0xff};
  assert(id == expected);
  assert(!ParseVaultId("00112233-4455-6677-8899-aabbccddeefg", id) &&
         id == expected);
  assert(Client::Available() == CUSTOS_OK);
  assert(Client::ValidateSecret("123456") == CUSTOS_OK);
  assert(Client::ValidateSecret("12345") == CUSTOS_PASSWORD_POLICY);
  const std::string exact = "caf\xc3\xa9-private9";
  const std::string decomposed = "cafe\xcc\x81-private9";
  Fixture fixture;
  {
    Client client({&fixture, &Fixture::Call, nullptr});
    assert(client.Prepare(id, 1, exact) == CUSTOS_OK);
    Buffer kit, exported_id, out;
    assert(client.ExportPrepared(kit, exported_id) == CUSTOS_OK);
    assert(kit.bytes().size() == 90 && exported_id.bytes().size() == 16);
    assert(std::equal(exported_id.bytes().begin(), exported_id.bytes().end(),
                      id.begin()));
    assert(client.OpenJournal(journal) == CUSTOS_OK);
    assert(client.Create({}) != CUSTOS_OK && fixture.creates == 0);
    const auto kit_file = root / "synthetic-recovery-kit";
    {
      std::ofstream saved(kit_file, std::ios::binary | std::ios::out);
      assert(saved);
      saved.write(reinterpret_cast<const char*>(kit.bytes().data()),
                  static_cast<std::streamsize>(kit.bytes().size()));
      saved.close();
      assert(saved);
    }
    std::ifstream saved(kit_file, std::ios::binary);
    std::vector<uint8_t> readback((std::istreambuf_iterator<char>(saved)), {});
    assert(!saved.bad() && readback.size() == 90);
    assert(client.Create(readback) == CUSTOS_OK && fixture.creates == 1);
    std::fill(readback.begin(), readback.end(), uint8_t{0});
    assert(client.status() == CUSTOS_LOCKED && !fixture.mounted);
    assert(client.Command(CUSTOS_UNLOCK, "wrong-secret9", {}, out) ==
           CUSTOS_AUTHENTICATION);
    assert(client.Command(CUSTOS_UNLOCK, decomposed, {}, out) ==
           CUSTOS_AUTHENTICATION);
    assert(fixture.opens == 0 && out.bytes().empty());
    fixture.reenter = &client;
    assert(client.Command(CUSTOS_UNLOCK, exact, {}, out) == CUSTOS_OK);
    fixture.reenter = nullptr;
    assert(fixture.reentry_result == CUSTOS_BUSY);
    assert(client.status() == CUSTOS_UNLOCKED && !out.bytes().empty());
    const auto journal_before_auth = [&] {
      std::ifstream file(journal, std::ios::binary);
      return std::string(std::istreambuf_iterator<char>(file), {});
    }();
    const int opens_before_auth = fixture.opens;
    assert(client.Command(CUSTOS_AUTHENTICATE, "wrong-secret9", {}, out) ==
           CUSTOS_AUTHENTICATION);
    assert(client.status() == CUSTOS_UNLOCKED && fixture.mounted &&
           out.bytes().empty());
    assert(client.Command(CUSTOS_AUTHENTICATE, exact, {}, out) == CUSTOS_OK);
    assert(client.status() == CUSTOS_UNLOCKED && fixture.mounted &&
           fixture.opens == opens_before_auth && out.bytes().empty());
    std::ifstream after_auth(journal, std::ios::binary);
    assert(std::string(std::istreambuf_iterator<char>(after_auth), {}) ==
           journal_before_auth);
    uint32_t foreign_thread = CUSTOS_OK;
    std::thread other([&] {
      Buffer ignored;
      foreign_thread = client.Command(CUSTOS_BEGIN_LOCK, {}, {}, ignored);
    });
    other.join();
    assert(foreign_thread == CUSTOS_STATE_ERROR);
    assert(client.Command(CUSTOS_BEGIN_LOCK, {}, {}, out) == CUSTOS_OK);
    assert(client.status() == CUSTOS_SEALING && fixture.mounted);
    fixture.busy = true;
    assert(client.Command(CUSTOS_FINISH_LOCK, {}, {}, out) == CUSTOS_BUSY);
    assert(client.status() == CUSTOS_SEALING);
    fixture.busy = false;
    assert(client.Command(CUSTOS_FINISH_LOCK, {}, {}, out) == CUSTOS_OK);
    assert(client.status() == CUSTOS_LOCKED && !fixture.mounted);
  }
  assert(fixture.releases == 1 && std::filesystem::exists(journal));
  {
    Client client({&fixture, &Fixture::Call, nullptr});
    Buffer out;
    assert(client.OpenJournal(journal) == CUSTOS_OK);
    assert(client.Load(id) == CUSTOS_OK &&
           client.status() == CUSTOS_RECOVERY_REQUIRED);
    assert(client.Command(CUSTOS_UNLOCK, exact, {}, out) == CUSTOS_STATE_ERROR);
    const int before = fixture.recoveries;
    assert(client.Command(CUSTOS_RECOVER, "wrong-secret9", {}, out) ==
           CUSTOS_AUTHENTICATION);
    assert(fixture.recoveries == before);
    assert(client.Command(CUSTOS_RECOVER, exact, {}, out) == CUSTOS_OK);
    fixture.fail_open = true;
    assert(client.Command(CUSTOS_UNLOCK, exact, {}, out) == CUSTOS_ADAPTER_ERROR);
    assert(client.status() == CUSTOS_RECOVERY_REQUIRED && fixture.mounted &&
           out.bytes().empty());
    assert(std::filesystem::exists(journal));
    fixture.fail_open = false;
    assert(client.Command(CUSTOS_RECOVER, exact, {}, out) == CUSTOS_OK);
    assert(client.Command(CUSTOS_UNLOCK, exact, {}, out) == CUSTOS_OK);
    assert(client.Command(CUSTOS_BEGIN_LOCK, {}, {}, out) == CUSTOS_OK);
    assert(client.Command(CUSTOS_FINISH_LOCK, {}, {}, out) == CUSTOS_OK);
  }
  assert(fixture.releases == 2 && !fixture.mounted);
  return 0;
}
