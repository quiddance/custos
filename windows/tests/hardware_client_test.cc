// Reuse the portable binding fixture; all hardware keys below are test doubles.
#define main RunPortableBindingFixture
#include "client_test.cc"
#undef main

namespace {
struct HardwareFixture {
  struct Slot {
    std::array<uint8_t, 16> id;
    std::array<uint8_t, 32> key;
    uint32_t protection;
  };
  Fixture storage;
  std::vector<Slot> slots;
  const void* preparation_owner = nullptr;
  uint32_t failure = AVEN_OK, store_failure = AVEN_OK;
  uint32_t key_reentry = AVEN_OK;
  int key_calls = 0, adoptions = 0;
  Client* reenter = nullptr;
  BackendCallbacks backend() { return {this, Backend, nullptr, Admit}; }
  HardwareCallbacks hardware() { return {this, Key}; }
  static uint32_t Backend(void* raw,
                          uint32_t operation,
                          const uint8_t* id,
                          const uint8_t* record,
                          size_t record_len,
                          const uint8_t* key,
                          size_t key_len,
                          uint8_t* out,
                          size_t capacity,
                          size_t* written) {
    return Fixture::Call(&static_cast<HardwareFixture*>(raw)->storage,
                         operation, id, record, record_len, key, key_len, out,
                         capacity, written);
  }
  static uint32_t Admit(void* raw,
                        const uint8_t*,
                        const void* owner,
                        bool adopt) {
    auto& f = *static_cast<HardwareFixture*>(raw);
    if (adopt) {
      if (!f.storage.acquired || f.preparation_owner != owner)
        return AVEN_BUSY;
      f.preparation_owner = nullptr;
      ++f.adoptions;
      return AVEN_OK;
    }
    if (f.storage.acquired || f.preparation_owner)
      return AVEN_BUSY;
    f.storage.acquired = true;
    f.preparation_owner = owner;
    return AVEN_OK;
  }
  static uint32_t Key(void* raw,
                      uint32_t operation,
                      uint32_t protection,
                      const uint8_t* id,
                      uint8_t* bytes) {
    auto& f = *static_cast<HardwareFixture*>(raw);
    ++f.key_calls;
    if (f.reenter) {
      AvenHardwareAvailability ignored{};
      f.key_reentry = f.reenter->HardwareAvailability(1000, ignored);
      assert(f.reenter->UsesHardwareAuthentication() == UINT32_MAX);
    }
    if (operation == 3) {
      bytes[0] = 5;  // Device custody + OS presence, no biometric-only claim.
      return AVEN_OK;
    }
    const auto found =
        std::find_if(f.slots.begin(), f.slots.end(), [&](const auto& slot) {
          return std::equal(slot.id.begin(), slot.id.end(), id);
        });
    if (operation == 2) {
      if (f.store_failure)
        return f.store_failure;
      if (found != f.slots.end())
        return AVEN_CONFLICT;
      Slot slot{};
      std::copy_n(id, slot.id.size(), slot.id.begin());
      std::copy_n(bytes, slot.key.size(), slot.key.begin());
      slot.protection = protection;
      f.slots.push_back(slot);
      return AVEN_OK;
    }
    if (operation != 1)
      return AVEN_INVALID;
    if (f.failure)
      return f.failure;
    if (found == f.slots.end() || found->protection != protection)
      return AVEN_UNAVAILABLE;
    std::copy(found->key.begin(), found->key.end(), bytes);
    return AVEN_OK;
  }
};
std::string FileBytes(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  assert(file);
  return {std::istreambuf_iterator<char>(file), {}};
}
}  // namespace

int main(int argc, char** argv) {
  assert(RunPortableBindingFixture(argc, argv) == 0);
  const std::filesystem::path root(argv[1]);
  std::array<uint8_t, 16> id{};
  assert(ParseVaultId("00112233-4455-6677-8899-aabbccddeeff", id));
  AvenHardwareRequest request{};
  request.mode = 1;
  request.presence = 3;
  request.failures_before_fallback = 3;
  request.initial_delay_seconds = 1;
  request.maximum_delay_seconds = 300;
  request.now_seconds = 1000;
  {
    Fixture backend;
    HardwareFixture keys;
    Client missing_admission({&backend, Fixture::Call, nullptr},
                             keys.hardware());
    const auto absent = (root / "no-admission.sqlite").string();
    assert(missing_admission.OpenHardwareJournal(id, absent) ==
           AVEN_UNAVAILABLE);
    assert(missing_admission.PrepareHardware(id, request, "123456") ==
           AVEN_STATE_ERROR);
    assert(!std::filesystem::exists(absent) && keys.key_calls == 0);
  }
  {
    HardwareFixture cancelled;
    cancelled.store_failure = AVEN_CANCELLED;
    const auto path = (root / "cancelled-enrollment.sqlite").string();
    {
      Client client(cancelled.backend(), cancelled.hardware());
      assert(client.OpenHardwareJournal(id, path) == AVEN_OK);
      assert(client.PrepareHardware(id, request, "123456") == AVEN_CANCELLED);
      assert(cancelled.slots.empty() && cancelled.storage.acquired);
      Buffer kit, returned_id;
      assert(client.ExportPrepared(kit, returned_id) == AVEN_STATE_ERROR);
      Client other(cancelled.backend(), cancelled.hardware());
      const auto other_path = (root / "cancel-conflict.sqlite").string();
      assert(other.OpenHardwareJournal(id, other_path) == AVEN_BUSY);
      assert(!std::filesystem::exists(other_path));
    }
    // A failed preparation never fabricates RELEASE; native Storage retains its
    // OS lease until its own destruction after Client/journal are gone.
    assert(cancelled.storage.acquired && cancelled.storage.releases == 0);
  }
  HardwareFixture fixture;
  const auto journal = (root / "hardware.sqlite").string();
  Buffer retained_kit;
  {
    Client client(fixture.backend(), fixture.hardware());
    assert(client.OpenHardwareJournal(id, journal) == AVEN_OK);
    auto wrong_id = id;
    wrong_id[0] ^= 1;
    assert(client.PrepareHardware(wrong_id, request, "123456") ==
           AVEN_STATE_ERROR);
    assert(fixture.key_calls == 0);
    assert(client.PrepareHardware(id, request, "123456") == AVEN_OK);
    Buffer returned_id, out;
    assert(client.ExportPrepared(retained_kit, returned_id) == AVEN_OK);
    assert(client.Create({}) != AVEN_OK && fixture.adoptions == 0);
    assert(client.Create(retained_kit.bytes()) == AVEN_OK &&
           fixture.adoptions == 1);
    assert(client.UsesHardwareAuthentication() == 1 &&
           client.AuthenticationPolicy() == 2);
    Client other(fixture.backend(), fixture.hardware());
    const auto other_path = (root / "active-conflict.sqlite").string();
    assert(other.OpenHardwareJournal(id, other_path) == AVEN_BUSY);
    assert(!std::filesystem::exists(other_path));
    assert(other.OpenJournal(journal) == AVEN_OK);
    assert(other.Load(id) == AVEN_BUSY && fixture.adoptions == 1);
    request.operation = 2;
    request.credential = 2;
    fixture.reenter = &client;
    assert(client.HardwareCommand(request, {}, {}, out) == AVEN_OK);
    fixture.reenter = nullptr;
    assert(fixture.key_reentry == AVEN_BUSY &&
           client.status() == AVEN_UNLOCKED);
    AvenHardwareAvailability before{}, after{};
    assert(client.HardwareAvailability(1000, before) == AVEN_OK &&
           before.mode == 1);
    const auto opens = fixture.storage.opens;
    fixture.failure = AVEN_CANCELLED;
    request.operation = 3;
    assert(client.HardwareCommand(request, {}, {}, out) == AVEN_CANCELLED);
    assert(client.status() == AVEN_UNLOCKED && fixture.storage.mounted &&
           out.bytes().empty());
    assert(client.HardwareAvailability(1000, after) == AVEN_OK);
    assert(before.fallback_required == after.fallback_required &&
           before.password_retry_after_seconds ==
               after.password_retry_after_seconds &&
           before.presence_retry_after_seconds ==
               after.presence_retry_after_seconds);
    fixture.failure = AVEN_OK;
    assert(client.HardwareCommand(request, {}, {}, out) == AVEN_OK);
    assert(fixture.storage.opens == opens);
    uint32_t foreign_thread = AVEN_OK;
    std::thread other_thread([&] {
      Buffer ignored;
      foreign_thread = client.HardwareCommand(request, {}, {}, ignored);
      assert(client.UsesHardwareAuthentication() == UINT32_MAX);
    });
    other_thread.join();
    assert(foreign_thread == AVEN_STATE_ERROR);
    assert(client.Command(AVEN_BEGIN_LOCK, {}, {}, out) == AVEN_OK);
    assert(client.Command(AVEN_FINISH_LOCK, {}, {}, out) == AVEN_OK);
  }
  assert(retained_kit.bytes().size() == 90 && fixture.storage.releases == 1);
  {
    Client client(fixture.backend(), fixture.hardware());
    assert(client.OpenHardwareJournal(id, journal) == AVEN_OK);
    const auto before = FileBytes(journal);
    const auto key_calls = fixture.key_calls;
    assert(client.PrepareHardware(id, request, "654321") == AVEN_CONFLICT);
    assert(fixture.key_calls == key_calls && FileBytes(journal) == before);
    assert(client.Load(id) == AVEN_OK &&
           client.status() == AVEN_RECOVERY_REQUIRED);
    assert(client.UsesHardwareAuthentication() == 1);
    request.operation = 9;
    Buffer out;
    assert(client.HardwareCommand(request, {}, {}, out) == AVEN_OK);
    assert(client.Command(AVEN_BEGIN_LOCK, {}, {}, out) == AVEN_OK);
    assert(client.Command(AVEN_FINISH_LOCK, {}, {}, out) == AVEN_OK);
  }
  {
    // Synthetic lost metadata/device: kit recovery creates fresh test slots.
    fixture.slots.clear();
    Client client(fixture.backend(), fixture.hardware());
    assert(client.OpenHardwareJournal(
               id, (root / "restored.sqlite").string()) == AVEN_OK);
    request.mode = 3;
    assert(client.RestoreHardware(id, retained_kit.bytes(), request,
                                  "654321") == AVEN_OK);
    assert(client.UsesHardwareAuthentication() == 1 &&
           client.AuthenticationPolicy() == 1);
    Buffer out;
    assert(client.Command(AVEN_UNLOCK, "654321", {}, out) == AVEN_UNAVAILABLE);
    assert(!fixture.storage.mounted);
    request.operation = 2;
    request.credential = 1;
    assert(client.HardwareCommand(request, "654321", {}, out) == AVEN_OK);
    assert(client.Command(AVEN_BEGIN_LOCK, {}, {}, out) == AVEN_OK);
    assert(client.Command(AVEN_FINISH_LOCK, {}, {}, out) == AVEN_OK);
  }
  {
    HardwareFixture portable;
    Client client(portable.backend(), portable.hardware());
    assert(client.OpenHardwareJournal(id, (root / "binding.sqlite").string()) ==
           AVEN_OK);
    assert(client.Load(id) == AVEN_OK &&
           client.UsesHardwareAuthentication() == 0);
    assert(client.AuthenticationPolicy() == 1 && portable.key_calls == 0);
    AvenHardwareAvailability unavailable{};
    assert(client.HardwareAvailability(1000, unavailable) == AVEN_UNAVAILABLE);
    assert(client.UsesHardwareAuthentication() == 0 && portable.key_calls == 0);
  }
  return 0;
}
