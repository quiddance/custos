#include "webauthn_probe_checks.h"
#include <cassert>
#include <cstdio>
#if defined(NDEBUG)
#error Assertions must be enabled.
#endif
using namespace webauthn_probe;
int main() {
  Digest rp{};
  std::vector<uint8_t> data(55, 0);
  data[32] = 0xc5;
  data[54] = 3;
  const std::array<uint8_t, 3> id{7, 8, 9};
  data.insert(data.end(), id.begin(), id.end());
  const std::array<uint8_t, 11> cose{0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0};
  data.insert(data.end(), cose.begin(), cose.end());
  data.insert(data.end(), 256, 0x81);
  const std::array<uint8_t, 5> exponent{0x21, 0x43, 1, 0, 1};
  data.insert(data.end(), exponent.begin(), exponent.end());
  data.push_back(0xa1);
  data.push_back(0x6b);
  const std::string_view policy = "credProtect";
  data.insert(data.end(), policy.begin(), policy.end());
  data.push_back(3);
  assert(Creation(data, rp, id));
  for (size_t size = 0; size < data.size(); ++size)
    assert(!Creation(std::span(data).first(size), rp, id));
  for (uint8_t flags : {0x00, 0xc1, 0xc4, 0xcd, 0xd5, 0x45}) {
    auto changed = data; changed[32] = flags;
    assert(!Creation(changed, rp, id));
  }
  auto changed = data; changed[0] = 1; assert(!Creation(changed, rp, id));
  auto other_id = id; other_id[0] ^= 1; assert(!Creation(data, rp, other_id));
  changed = data; changed.back() = 2; assert(!Creation(changed, rp, id));
  changed = data; changed[61] = 1; assert(!Creation(changed, rp, id)); // duplicate COSE key
  changed = data; changed[54] = 4; assert(!Creation(changed, rp, id));
  changed = data; changed.push_back(0); assert(!Creation(changed, rp, id));
  CreationDiagnostic diagnostic;
  using Stage = CreationStage;
  assert(diagnostic.stage == Stage::NotChecked && diagnostic.detail == 0);
  assert(Creation(data, rp, id, &diagnostic));
  assert(diagnostic.stage == Stage::Passed && diagnostic.detail == 0);
  const auto classified = [&](Bytes value, Bytes credential, Stage expected, uint32_t detail = 0) {
    assert(!Creation(value, rp, credential, &diagnostic));
    assert(diagnostic.stage == expected && diagnostic.detail == detail);
  };
  classified(Bytes{}, id, Stage::AuthenticatorLength);
  classified(Bytes(data).first(40), id, Stage::AuthenticatorLength, 40);
  classified(std::vector<uint8_t>(8193), id, Stage::AuthenticatorLength, 8193);
  changed = data; changed[0] = 1; changed[32] = 0; // RP failure precedes flags
  classified(changed, id, Stage::RpHash);
  changed = data; changed[32] = 0x45;
  classified(changed, id, Stage::AuthenticatorFlags, 0x45);
  classified(data, {}, Stage::CredentialId);
  classified(data, other_id, Stage::CredentialId, 3);
  changed = data; changed[54] = 4;
  classified(changed, id, Stage::CredentialId, 4);
  changed = data; changed[61] = 1;
  classified(changed, id, Stage::CoseKey);
  changed = data; changed.back() = 2;
  classified(changed, id, Stage::AuthenticatorExtensions);
  assert(Creation(data, rp, id, &diagnostic)); // no stale failure after a valid parse
  assert(diagnostic.stage == Stage::Passed && diagnostic.detail == 0);
  for (Stage stage : {Stage::ApiResult, Stage::CredentialReceipt, Stage::OutputVersion,
                     Stage::ResidentKey, Stage::PrfEnabled, Stage::InternalTransport,
                     Stage::TypedPolicy, Stage::AuthenticatorBuffer, Stage::ClientBuffer,
                     Stage::ClientData}) {
    diagnostic = {};
    bool later_checked = false;
    const bool accepted = diagnostic.Require(false, stage, 7) && (later_checked = true);
    assert(!accepted && !later_checked && diagnostic.stage == stage && diagnostic.detail == 7);
  }
  // Adding diagnostics does not change any acceptance result in the truncation corpus.
  for (size_t size = 0; size <= data.size(); ++size) {
    const auto bytes = Bytes(data).first(size);
    assert(Creation(bytes, rp, id).has_value() == Creation(bytes, rp, id, &diagnostic).has_value());
  }
  // Snapshot evidence cannot turn the retained typed-policy failure into acceptance.
  CreationDiagnostic retained{Stage::TypedPolicy, 0};
  assert(Creation(data, rp, id, &diagnostic));
  assert(diagnostic.policy_state == 2 && diagnostic.policy_value == 3);
  assert(retained.stage == Stage::TypedPolicy && retained.detail == 0);
  changed = data; changed.back() = 2;
  assert(!Creation(changed, rp, id, &diagnostic));
  assert(diagnostic.policy_state == 2 && diagnostic.policy_value == 2);
  changed = data; changed.back() = 0xf5; // wrong policy type
  assert(!Creation(changed, rp, id, &diagnostic));
  assert(diagnostic.policy_state == 3);
  changed = data; changed.resize(data.size() - 14); changed.push_back(0xa0);
  assert(!Creation(changed, rp, id, &diagnostic));
  assert(diagnostic.policy_state == 1); // complete empty extension map
  changed = data; changed[61] = 1;
  assert(!Creation(changed, rp, id, &diagnostic));
  assert(diagnostic.stage == Stage::CoseKey && diagnostic.policy_state == 0);
  assert(!Creation(Bytes(data).first(37), rp, id, &diagnostic));
  assert(diagnostic.policy_state == 0 && diagnostic.policy_value == 0);
  // Every truncation and single-byte mutation preserves acceptance with observation.
  for (size_t size = 0; size <= data.size(); ++size) {
    const auto value = Bytes(data).first(size);
    assert(Creation(value, rp, id).has_value() == Creation(value, rp, id, &diagnostic).has_value());
  }
  for (size_t offset = 0; offset < data.size(); ++offset) {
    changed = data; changed[offset] ^= 1;
    assert(Creation(changed, rp, id).has_value() == Creation(changed, rp, id, &diagnostic).has_value());
  }
  std::vector<uint8_t> assertion(37, 0); assertion[32] = 5;
  assert(Assertion(assertion, rp, 0));
  assert(!Assertion(assertion, rp, 1));
  assertion.back() = 2; assert(Assertion(assertion, rp, 1));
  assert(!Assertion(assertion, rp, 2));
  assertion[32] = 1; assert(!Assertion(assertion, rp, 0));
  assertion[32] = 5; assertion.push_back(0); assert(!Assertion(assertion, rp, 0));
  assertion.resize(37); assertion.back() = 0;
  std::array<uint8_t, 256> signature{};
  std::array<uint8_t, 32> user{}, secret{};
  const std::array<uint8_t, 4> json{1, 2, 3, 4};
  AssertionReply reply{id, user, assertion, json, signature, secret, false};
  assert(ReplyMatches(reply, id, user, json, rp, 0));
  auto bad = reply; bad.id = other_id; assert(!ReplyMatches(bad, id, user, json, rp, 0));
  auto other_user = user; other_user[0] = 1;
  bad = reply; bad.user = other_user; assert(!ReplyMatches(bad, id, user, json, rp, 0));
  auto other_json = json; other_json[1] ^= 1;
  bad = reply; bad.client = other_json; assert(!ReplyMatches(bad, id, user, json, rp, 0));
  for (size_t size : {size_t(0), size_t(31)}) {
    bad = reply; bad.prf = std::span(secret).first(size);
    assert(!ReplyMatches(bad, id, user, json, rp, 0));
  }
  bad = reply; bad.extra_prf = true; assert(!ReplyMatches(bad, id, user, json, rp, 0));
  bad = reply; bad.signature = {}; assert(!ReplyMatches(bad, id, user, json, rp, 0));
  const auto receipt = CredentialReceipt(id); assert(receipt);
  assert(ReadCredentialReceipt(*receipt) == std::vector<uint8_t>(id.begin(), id.end()));
  for (size_t size = 0; size < receipt->size(); ++size)
    assert(!ReadCredentialReceipt(std::span(*receipt).first(size)));
  changed = *receipt; changed.push_back(0); assert(!ReadCredentialReceipt(changed));
  changed = *receipt; changed[0] ^= 1; assert(!ReadCredentialReceipt(changed));
  assert(!CredentialReceipt({}));
  assert(!CredentialReceipt(std::vector<uint8_t>(1025)));
  assert(ObservedCancellation(true, true, true, false, true)); // OS cancellation
  assert(ObservedCancellation(true, true, false, true, true)); // app cancellation
  assert(!ObservedCancellation(false, true, false, true, true)); // skipped OS call
  assert(!ObservedCancellation(true, false, false, true, true)); // late success
  assert(!ObservedCancellation(true, true, true, true, true)); // generation not revoked
  assert(!ObservedCancellation(true, true, false, true, false)); // cancel request failed
  assert(!ObservedCancellation(true, true, false, false, true)); // stale OS-cancel result
  Attempt attempt;
  const auto created = attempt.Begin(true); assert(created);
  assert(!attempt.Begin(false));
  attempt.Cancel(); assert(!attempt.Finish(*created)); // late creation is never accepted
  assert(!attempt.Begin(true)); // no retry after uncertain creation
  const auto request = attempt.Begin(false); assert(request);
  attempt.Cancel(); assert(!attempt.Finish(*request));
  const auto good = attempt.Begin(false); assert(good && attempt.Finish(*good));
  assert(!attempt.Finish(*good));
  std::puts("Bounded response, failure-stage, substitution, policy, receipt and cancellation checks passed.");
}
