#ifndef AVEN_WEBAUTHN_PROBE_CHECKS_H_
#define AVEN_WEBAUTHN_PROBE_CHECKS_H_
#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace webauthn_probe {
using Bytes = std::span<const uint8_t>;
using Digest = std::array<uint8_t, 32>;
inline constexpr std::array<uint8_t, 16> kAuthenticator{
    0x08, 0x98, 0x70, 0x58, 0xca, 0xdc, 0x4b, 0x81,
    0xb6, 0xe1, 0x30, 0xde, 0x50, 0xdc, 0xbe, 0x96};
inline constexpr std::string_view kRp = "sdk-prf-probe.quiddance.com";
inline constexpr std::string_view kOrigin = "https://sdk-prf-probe.quiddance.com";
inline bool Equal(Bytes a, Bytes b) {
  return std::ranges::equal(a, b);
}
class Cbor {
 public:
  explicit Cbor(Bytes bytes) : bytes_(bytes) {}
  std::optional<uint64_t> Head(uint8_t major) {
    if (bytes_.empty()) return std::nullopt;
    const uint8_t first = bytes_.front();
    bytes_ = bytes_.subspan(1);
    if ((first >> 5) != major) return std::nullopt;
    const uint8_t extra = first & 31;
    if (extra < 24) return extra;
    if (extra > 26) return std::nullopt;
    const size_t length = size_t(1) << (extra - 24);
    if (bytes_.size() < length) return std::nullopt;
    uint64_t value = 0;
    for (uint8_t byte : bytes_.first(length)) value = (value << 8) | byte;
    bytes_ = bytes_.subspan(length);
    if (value < (length == 1 ? 24u : length == 2 ? 256u : 65536u))
      return std::nullopt;
    return value;
  }
  std::optional<int64_t> Integer() {
    if (bytes_.empty()) return std::nullopt;
    const auto major = static_cast<uint8_t>(bytes_.front() >> 5);
    if (major > 1) return std::nullopt;
    const auto value = Head(major);
    if (!value) return std::nullopt;
    return major ? -1 - static_cast<int64_t>(*value) : static_cast<int64_t>(*value);
  }
  std::optional<Bytes> Data(uint8_t major, size_t maximum) {
    const auto size = Head(major);
    if (!size || *size > maximum || *size > bytes_.size()) return std::nullopt;
    const auto value = bytes_.first(static_cast<size_t>(*size));
    bytes_ = bytes_.subspan(static_cast<size_t>(*size));
    return value;
  }
  bool True() {
    if (bytes_.empty() || bytes_.front() != 0xf5) return false;
    bytes_ = bytes_.subspan(1);
    return true;
  }
  bool done() const { return bytes_.empty(); }
 private:
  Bytes bytes_;
};
inline bool TextIs(Bytes text, std::string_view wanted) {
  return std::ranges::equal(text, wanted);
}
enum class CreationStage : uint32_t {
  NotChecked = 0, ApiResult = 1, ResponseMissing = 2, CredentialReceipt = 3,
  OutputVersion = 4, ResidentKey = 5, PrfEnabled = 6, InternalTransport = 7,
  TypedPolicy = 8, AuthenticatorBuffer = 9, ClientBuffer = 10, ClientData = 11,
  AuthenticatorLength = 12, RpHash = 13, AuthenticatorFlags = 14,
  CredentialId = 15, CoseKey = 16, AuthenticatorExtensions = 17, Passed = 18,
};
struct CreationDiagnostic {
  CreationStage stage = CreationStage::NotChecked;
  uint32_t detail = 0;
  // 0: not evaluated; 1: absent in a complete map; 2: integer read; 3: malformed/unresolved.
  uint32_t policy_state = 0;
  int64_t policy_value = 0;
  bool Require(bool condition, CreationStage failure, uint32_t value = 0) {
    if (!condition) { stage = failure; detail = value; }
    return condition;
  }
};
struct PublicKey {
  std::array<uint8_t, 256> modulus{};
};
inline std::optional<PublicKey> Rsa(Cbor& cbor) {
  if (cbor.Head(5) != 4) return std::nullopt;
  unsigned seen = 0;
  PublicKey result;
  for (unsigned i = 0; i < 4; ++i) {
    const auto key = cbor.Integer();
    if (!key) return std::nullopt;
    unsigned bit = 0;
    if (*key == 1) {
      bit = 1;
      if (cbor.Integer() != 3) return std::nullopt;
    } else if (*key == 3) {
      bit = 2;
      if (cbor.Integer() != -257) return std::nullopt;
    } else if (*key == -1) {
      bit = 4;
      auto n = cbor.Data(2, 256);
      if (!n || n->size() != 256 || !(n->front() & 0x80) || !(n->back() & 1))
        return std::nullopt;
      std::ranges::copy(*n, result.modulus.begin());
    } else if (*key == -2) {
      bit = 8;
      auto e = cbor.Data(2, 3);
      constexpr std::array<uint8_t, 3> expected{1, 0, 1};
      if (!e || !Equal(*e, expected)) return std::nullopt;
    } else {
      return std::nullopt;
    }
    if (seen & bit) return std::nullopt;
    seen |= bit;
  }
  return seen == 15 ? std::optional(result) : std::nullopt;
}
inline bool Extensions(Cbor& cbor, bool creation, CreationDiagnostic* diagnostic = nullptr) {
  if (diagnostic) diagnostic->policy_state = 3;
  const auto count = cbor.Head(5);
  if (diagnostic && count == 0 && cbor.done()) diagnostic->policy_state = 1;
  if (!count || *count == 0 || *count > 2) return false;
  bool protection = false, hmac = false;
  for (uint64_t i = 0; i < *count; ++i) {
    const auto key = cbor.Data(3, 16);
    if (!key) return false;
    if (TextIs(*key, "credProtect") && creation && !protection) {
      protection = true;
      const auto value = cbor.Integer();
      if (diagnostic && value) {
        diagnostic->policy_state = 2;
        diagnostic->policy_value = *value;
      }
      if (value != 3) return false;
    } else if (TextIs(*key, "hmac-secret") && !hmac) {
      hmac = true;
      if (creation) {
        if (!cbor.True()) return false;
      } else {
        const auto value = cbor.Data(2, 64);
        if (!value || (value->size() != 32 && value->size() != 64)) return false;
      }
    } else {
      return false;
    }
  }
  if (diagnostic && cbor.done() && !protection) diagnostic->policy_state = 1;
  return cbor.done() && (!creation || protection);
}
inline std::optional<uint32_t> Header(Bytes data, const Digest& rp, bool creation) {
  if (data.size() < 37 || data.size() > 8192 || !Equal(data.first<32>(), rp))
    return std::nullopt;
  const uint8_t flags = data[32];
  if (creation ? flags != 0xc5 : (flags != 0x05 && flags != 0x85))
    return std::nullopt;
  uint32_t counter = 0;
  for (uint8_t byte : data.subspan(33, 4)) counter = (counter << 8) | byte;
  return counter;
}
inline std::optional<PublicKey> Creation(Bytes data, const Digest& rp, Bytes id,
                                         CreationDiagnostic* diagnostic = nullptr) {
  if (diagnostic) *diagnostic = {};
  const auto reject = [&](CreationStage stage, size_t detail = 0) -> std::optional<PublicKey> {
    if (diagnostic) {
      diagnostic->stage = stage;
      diagnostic->detail = static_cast<uint32_t>(std::min(detail, size_t(UINT32_MAX)));
    }
    return std::nullopt;
  };
  if (!Header(data, rp, true)) {
    if (data.size() < 37 || data.size() > 8192)
      return reject(CreationStage::AuthenticatorLength, data.size());
    if (!Equal(data.first<32>(), rp)) return reject(CreationStage::RpHash);
    return reject(CreationStage::AuthenticatorFlags, data[32]);
  }
  if (data.size() < 55) return reject(CreationStage::AuthenticatorLength, data.size());
  if (id.empty() || id.size() > 1024) return reject(CreationStage::CredentialId, id.size());
  const size_t length = (size_t(data[53]) << 8) | data[54];
  if (length != id.size() || length > data.size() - 55 ||
      !Equal(data.subspan(55, length), id)) return reject(CreationStage::CredentialId, length);
  Cbor cbor(data.subspan(55 + length));
  const auto key = Rsa(cbor);
  if (!key) return reject(CreationStage::CoseKey);
  if (!Extensions(cbor, true, diagnostic)) return reject(CreationStage::AuthenticatorExtensions);
  if (diagnostic) diagnostic->stage = CreationStage::Passed;
  return key;
}
inline bool Assertion(Bytes data, const Digest& rp, uint32_t prior) {
  const auto counter = Header(data, rp, false);
  if (!counter || ((prior != 0 || *counter != 0) && *counter <= prior)) return false;
  if (data[32] & 0x80) {
    Cbor cbor(data.subspan(37));
    return Extensions(cbor, false);
  }
  return data.size() == 37;
}
struct AssertionReply {
  Bytes id, user, auth, client, signature, prf;
  bool extra_prf = false;
};
inline bool ReplyMatches(const AssertionReply& reply, Bytes id, Bytes user,
                         Bytes client, const Digest& rp, uint32_t counter) {
  return Equal(reply.id, id) && Equal(reply.user, user) && Equal(reply.client, client) &&
         reply.signature.size() == 256 && reply.prf.size() == 32 && !reply.extra_prf &&
         Assertion(reply.auth, rp, counter);
}
inline std::optional<std::vector<uint8_t>> CredentialReceipt(Bytes id) {
  if (id.empty() || id.size() > 1024) return std::nullopt;
  std::vector<uint8_t> result{'A','V','P','R','F','I','D','1'};
  result.push_back(static_cast<uint8_t>(id.size() >> 8));
  result.push_back(static_cast<uint8_t>(id.size()));
  result.insert(result.end(), id.begin(), id.end());
  return result;
}
inline std::optional<std::vector<uint8_t>> ReadCredentialReceipt(Bytes bytes) {
  constexpr std::array<uint8_t, 8> magic{'A','V','P','R','F','I','D','1'};
  if (bytes.size() < 11 || bytes.size() > 1034 || !Equal(bytes.first<8>(), magic))
    return std::nullopt;
  const size_t length = (size_t(bytes[8]) << 8) | bytes[9];
  if (length == 0 || length != bytes.size() - 10) return std::nullopt;
  return std::vector<uint8_t>(bytes.begin() + 10, bytes.end());
}
inline bool ObservedCancellation(bool entered, bool os_cancelled, bool current,
                                 bool local_cancelled, bool request_ok) {
  return entered && os_cancelled && request_ok && (current != local_cancelled);
}
struct Attempt {
  uint64_t generation = 0;
  bool busy = false;
  bool creation_started = false;
  std::optional<uint64_t> Begin(bool creation) {
    if (busy || (creation && creation_started)) return std::nullopt;
    creation_started |= creation;
    busy = true;
    return ++generation;
  }
  void Cancel() { if (busy) ++generation; }
  bool Finish(uint64_t token) {
    const bool accepted = busy && token == generation;
    busy = false;
    return accepted;
  }
};
}  // namespace webauthn_probe
#endif
