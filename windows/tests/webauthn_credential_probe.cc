#include "aven_crypto_windows_files.h"
#include "webauthn_probe_checks.h"
#include <webauthn.h>
#include <strsafe.h>

#include <atomic>
#include <cstdio>
#include <thread>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace {
namespace vf = aven::windows::vault_files;
namespace native = aven::windows::space_vault;
namespace check = webauthn_probe;
using check::Bytes;
using check::Digest;
constexpr wchar_t kRp[] = L"sdk-prf-probe.quiddance.com";
constexpr wchar_t kWindowClass[] = L"QuiddanceSdkPrfProbe";
constexpr UINT_PTR kTimer = 1;
enum Action : unsigned { Create = 101, Readback, OsCancel, AppCancel, Cancel, Delete };

std::optional<Bytes> View(const BYTE* data, size_t length, size_t maximum) {
  if (length > maximum || (length && !data)) return std::nullopt;
  if (!length) return Bytes{};
  // SAFETY: Windows owns the returned allocation. Callers supply its declared
  // length; reject null or oversized buffers before forming a view.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  return Bytes(data, length);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
}
Bytes Text(std::string_view value) {
  // SAFETY: the string_view owns this extent; the byte view has the same length.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  return Bytes(reinterpret_cast<const uint8_t*>(value.data()), value.size());
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
}
bool Random(std::span<uint8_t> out) {
  return out.size() <= MAXDWORD &&
         BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
}
std::optional<Digest> Hash(Bytes data) {
  native::NativeHashAlgorithm algorithm;
  BCRYPT_HASH_HANDLE hash = nullptr;
  if (data.size() > 16384 ||
      BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
      BCryptCreateHash(algorithm.value, &hash, nullptr, 0, nullptr, 0, 0) < 0)
    return std::nullopt;
  Digest result{};
  const bool ok = BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                                 static_cast<ULONG>(data.size()), 0) >= 0 &&
                  BCryptFinishHash(hash, result.data(), 32, 0) >= 0;
  BCryptDestroyHash(hash);
  return ok ? std::optional(result) : std::nullopt;
}
std::string Base64Url(Bytes bytes) {
  constexpr std::string_view alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string result;
  unsigned bits = 0, value = 0;
  for (uint8_t byte : bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      result += alphabet[(value >> bits) & 63];
    }
  }
  if (bits) result += alphabet[(value << (6 - bits)) & 63];
  return result;
}
std::optional<std::string> ClientData(bool creation) {
  Digest challenge{};
  if (!Random(challenge)) return std::nullopt;
  return std::string("{\"type\":\"") + (creation ? "webauthn.create" : "webauthn.get") +
         "\",\"challenge\":\"" + Base64Url(challenge) + "\",\"origin\":\"" +
         std::string(check::kOrigin) + "\",\"crossOrigin\":false}";
}
bool Verify(const check::PublicKey& public_key, Bytes data, Bytes signature) {
  if (signature.size() != 256) return false;
  const auto hash = Hash(data);
  if (!hash) return false;
  native::NativeHashAlgorithm algorithm;
  BCRYPT_KEY_HANDLE key = nullptr;
  BCRYPT_RSAKEY_BLOB header{BCRYPT_RSAPUBLIC_MAGIC, 2048, 3, 256, 0, 0};
  const auto encoded = std::bit_cast<std::array<uint8_t, sizeof(header)>>(header);
  std::vector<uint8_t> blob(encoded.begin(), encoded.end());
  blob.insert(blob.end(), {1, 0, 1});
  blob.insert(blob.end(), public_key.modulus.begin(), public_key.modulus.end());
  if (BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_RSA_ALGORITHM, nullptr, 0) < 0 ||
      BCryptImportKeyPair(algorithm.value, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key,
                          blob.data(), static_cast<ULONG>(blob.size()), 0) < 0)
    return false;
  BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
  auto verify = [&](Bytes value) {
    return BCryptVerifySignature(key, &padding, const_cast<PUCHAR>(hash->data()), 32,
                                 const_cast<PUCHAR>(value.data()),
                                 static_cast<ULONG>(value.size()), BCRYPT_PAD_PKCS1);
  };
  const bool valid = verify(signature) >= 0;
  std::array<uint8_t, 256> changed{};
  std::ranges::copy(signature, changed.begin());
  changed.front() ^= 1;
  const bool tamper_refused = verify(changed) < 0;
  SecureZeroMemory(changed.data(), changed.size());
  BCryptDestroyKey(key);
  return valid && tamper_refused;
}
struct Api {
  HMODULE module = nullptr;
#define API_FIELD(name) decltype(&::name) name = nullptr
  API_FIELD(WebAuthNGetApiVersionNumber);
  API_FIELD(WebAuthNAuthenticatorMakeCredential);
  API_FIELD(WebAuthNAuthenticatorGetAssertion);
  API_FIELD(WebAuthNFreeCredentialAttestation);
  API_FIELD(WebAuthNFreeAssertion);
  API_FIELD(WebAuthNGetCancellationId);
  API_FIELD(WebAuthNCancelCurrentOperation);
  API_FIELD(WebAuthNDeletePlatformCredential);
#undef API_FIELD
  Api() {
    module = LoadLibraryExW(L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) return;
#define LOAD(name) name = reinterpret_cast<decltype(name)>(GetProcAddress(module, #name))
    LOAD(WebAuthNGetApiVersionNumber);
    LOAD(WebAuthNAuthenticatorMakeCredential);
    LOAD(WebAuthNAuthenticatorGetAssertion);
    LOAD(WebAuthNFreeCredentialAttestation);
    LOAD(WebAuthNFreeAssertion);
    LOAD(WebAuthNGetCancellationId);
    LOAD(WebAuthNCancelCurrentOperation);
    LOAD(WebAuthNDeletePlatformCredential);
#undef LOAD
  }
  ~Api() { if (module) FreeLibrary(module); }
  bool Ready() const {
    return WebAuthNGetApiVersionNumber && WebAuthNGetApiVersionNumber() == 9 &&
           WebAuthNAuthenticatorMakeCredential && WebAuthNAuthenticatorGetAssertion &&
           WebAuthNFreeCredentialAttestation && WebAuthNFreeAssertion &&
           WebAuthNGetCancellationId && WebAuthNCancelCurrentOperation &&
           WebAuthNDeletePlatformCredential;
  }
};
bool SameWide(const wchar_t* text, std::wstring_view expected) {
  size_t length = 0;
  if (!text || FAILED(StringCchLengthW(text, expected.size() + 1, &length)) ||
      length != expected.size()) return false;
  // SAFETY: the Windows string is terminated within the validated bound.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  const std::wstring_view value(text, length);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
  return value == expected;
}
bool Cancelled(HRESULT result) {
  return result == NTE_USER_CANCELLED || result == HRESULT_FROM_WIN32(ERROR_CANCELLED);
}
void Wipe(WEBAUTHN_HMAC_SECRET_SALT* value) {
  if (!value) return;
  if (value->pbFirst && value->cbFirst <= 4096)
    SecureZeroMemory(value->pbFirst, value->cbFirst);
  if (value->pbSecond && value->cbSecond <= 4096)
    SecureZeroMemory(value->pbSecond, value->cbSecond);
}
bool Protection(const WEBAUTHN_EXTENSIONS& extensions) {
  if (!extensions.pExtensions || extensions.cExtensions == 0 || extensions.cExtensions > 2)
    return false;
  // SAFETY: Windows owns this bounded array of output extension descriptors.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  const std::span values(extensions.pExtensions, extensions.cExtensions);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
  bool protection = false, hmac = false;
  for (const auto& item : values) {
    size_t length = 0;
    if (!item.pwszExtensionIdentifier ||
        FAILED(StringCchLengthW(item.pwszExtensionIdentifier, 33, &length))) return false;
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
    const std::wstring_view name(item.pwszExtensionIdentifier, length);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
    const auto bytes = View(static_cast<const BYTE*>(item.pvExtension), item.cbExtension, 4);
    if (!bytes || bytes->size() != 4) return false;
    std::array<uint8_t, 4> encoded{};
    std::ranges::copy(*bytes, encoded.begin());
    const auto value = std::bit_cast<DWORD>(encoded);
    if (name == L"credProtect" && !protection && value == 3) protection = true;
    else if (name == L"hmac-secret" && !hmac && value == TRUE) hmac = true;
    else return false;
  }
  return protection;
}
struct Outcome {
  HRESULT status = E_FAIL;
  bool entered = false;
  bool valid = false;
  bool durable_id = false;
  check::CreationDiagnostic creation;
  std::string snapshot = " snapshot_evaluated=0";
  std::vector<uint8_t> id;
  std::optional<check::PublicKey> public_key;
  uint32_t counter = 0;
};
struct Probe {
  Api api;
  std::wstring root;
  native::Handle directory, lease, receipt_handle;
  HWND window = nullptr, label = nullptr;
  std::array<HWND, 6> buttons{};
  check::Attempt attempt;
  Digest user{}, salt{}, rp_hash{};
  std::vector<uint8_t> id;
  std::optional<check::PublicKey> public_key;
  uint32_t counter = 0;
  bool cleanup_only = false, stopped = false, closing = false, deleted = false;
  bool readback = false, os_cancel = false, app_cancel = false, delete_started = false;
  bool cancelled = false, cancel_request_ok = true;
  Action action = Create;
  GUID cancellation{};
  uint64_t token = 0, started = 0;
  unsigned event = 0;
  std::thread worker;
  std::atomic<bool> done{false}, abort_request{false};
  Outcome outcome;

  ~Probe() { if (worker.joinable()) worker.join(); }
  bool Save(std::wstring_view name, Bytes bytes) {
    const auto path = vf::Join(root, name);
    if (!vf::WriteNew(path, bytes)) return false;
    const auto read = vf::Read(path, 4096);
    return read && check::Equal(*read, bytes);
  }
  bool Event(std::string_view text) {
    if (++event > 16) return false;
    const auto name = std::wstring(cleanup_only ? L"resume-event-" : L"event-") +
                      std::to_wstring(event) + L".txt";
    return Save(name, Text(text));
  }
  void Show(const wchar_t* message) {
    SetWindowTextW(label, message);
    const bool idle = !attempt.busy && !closing;
    EnableWindow(buttons[0], idle && !cleanup_only && !stopped && !attempt.creation_started);
    EnableWindow(buttons[1], idle && !stopped && public_key.has_value() && !readback);
    EnableWindow(buttons[2], idle && !stopped && readback && !os_cancel);
    EnableWindow(buttons[3], idle && !stopped && readback && !app_cancel);
    EnableWindow(buttons[4], attempt.busy && action != Delete && !cancelled);
    EnableWindow(buttons[5], idle && !id.empty() && !deleted && !delete_started);
  }
  Outcome CreateCredential(GUID cancel_id) {
    Outcome result;
    const auto json = ClientData(true);
    if (!json) return result;
    WEBAUTHN_RP_ENTITY_INFORMATION rp{1, kRp, L"Quiddance SDK disposable PRF probe", nullptr};
    WEBAUTHN_USER_ENTITY_INFORMATION account{
        1, 32, user.data(), L"sdk-prf-probe", nullptr, L"Disposable SDK test credential"};
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER algorithm{1, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, -257};
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS algorithms{1, &algorithm};
    WEBAUTHN_CLIENT_DATA client{1, static_cast<DWORD>(json->size()),
                              const_cast<PBYTE>(Text(*json).data()), WEBAUTHN_HASH_ALGORITHM_SHA_256};
    WEBAUTHN_CRED_PROTECT_EXTENSION_IN protection{WEBAUTHN_USER_VERIFICATION_REQUIRED, TRUE};
    WEBAUTHN_EXTENSION extension{WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
                                sizeof(protection), &protection};
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS options{};
    options.dwVersion = 9;
    options.dwTimeoutMilliseconds = 60000;
    options.Extensions = {1, &extension};
    options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
    options.bRequireResidentKey = TRUE;
    options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    options.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE;
    options.pCancellationId = &cancel_id;
    options.bEnablePrf = TRUE;
    WEBAUTHN_HMAC_SECRET_SALT creation_input{32, salt.data(), 0, nullptr};
    options.pPRFGlobalEval = &creation_input;
    options.cbAuthenticatorId = static_cast<DWORD>(check::kAuthenticator.size());
    options.pbAuthenticatorId = const_cast<PBYTE>(check::kAuthenticator.data());
    PWEBAUTHN_CREDENTIAL_ATTESTATION attestation = nullptr;
    if (abort_request.load(std::memory_order_acquire)) {
      result.status = HRESULT_FROM_WIN32(ERROR_CANCELLED); return result;
    }
    result.entered = true;
    result.status = api.WebAuthNAuthenticatorMakeCredential(
        window, &rp, &account, &algorithms, &client, &options, &attestation);
    result.creation.stage = result.status == S_OK ? check::CreationStage::ResponseMissing
                                                  : check::CreationStage::ApiResult;
    if (attestation) {
      // Capture only the returned credential ID, even on a late/cancelled result.
      const auto returned_id = View(attestation->pbCredentialId, attestation->cbCredentialId, 1024);
      if (returned_id && !returned_id->empty()) {
        const auto receipt = check::CredentialReceipt(*returned_id);
        result.durable_id = receipt && Save(L"credential.bin", *receipt);
        if (result.durable_id) result.id.assign(returned_id->begin(), returned_id->end());
      }
      // Observe independently; this snapshot never supplies an acceptance result.
      result.snapshot += " snapshot_version=" + std::to_string(attestation->dwVersion);
      if (result.status == S_OK && attestation->dwVersion == 8) {
        const auto auth = View(attestation->pbAuthenticatorData, attestation->cbAuthenticatorData, 8192);
        const auto client_data = View(attestation->pbClientDataJSON, attestation->cbClientDataJSON, 1024);
        check::CreationDiagnostic observed;
        if (auth && result.durable_id) (void)check::Creation(*auth, rp_hash, result.id, &observed);
        const auto* prf = attestation->pHmacSecret;
        result.snapshot = " snapshot_evaluated=1 snapshot_version=8";
        result.snapshot += " snapshot_resident=" + std::to_string(attestation->bResidentKey != FALSE) +
            " snapshot_prf_enabled=" + std::to_string(attestation->bPrfEnabled != FALSE) +
            " snapshot_transport=" + std::to_string(attestation->dwUsedTransport) +
            " snapshot_extensions=" + std::to_string(attestation->Extensions.cExtensions) +
            " snapshot_extensions_pointer=" + std::to_string(attestation->Extensions.pExtensions != nullptr) +
            " snapshot_auth_length=" + std::to_string(attestation->cbAuthenticatorData) +
            " snapshot_auth_admitted=" + std::to_string(auth.has_value()) +
            " snapshot_auth_flags=" + std::to_string(auth && auth->size() >= 37 ? (*auth)[32] : -1) +
            " snapshot_auth_stage=" + std::to_string(static_cast<uint32_t>(observed.stage)) +
            " snapshot_auth_detail=" + std::to_string(observed.detail) +
            " snapshot_policy_state=" + std::to_string(observed.policy_state) +
            " snapshot_policy_value=" + std::to_string(observed.policy_value) +
            " snapshot_client_length=" + std::to_string(attestation->cbClientDataJSON) +
            " snapshot_client_match=" + std::to_string(client_data && !client_data->empty()
                ? check::Equal(*client_data, Text(*json)) : -1) +
            " snapshot_prf_present=" + std::to_string(prf != nullptr) +
            " snapshot_prf_first_length=" + std::to_string(prf ? int64_t(prf->cbFirst) : -1) +
            " snapshot_prf_first_pointer=" + std::to_string(prf ? prf->pbFirst != nullptr : -1) +
            " snapshot_prf_second_length=" + std::to_string(prf ? int64_t(prf->cbSecond) : -1) +
            " snapshot_prf_second_pointer=" + std::to_string(prf ? prf->pbSecond != nullptr : -1);
      }
      auto& diagnostic = result.creation;
      using Stage = check::CreationStage;
      if (diagnostic.Require(result.status == S_OK, Stage::ApiResult) &&
          diagnostic.Require(result.durable_id, Stage::CredentialReceipt, attestation->cbCredentialId) &&
          diagnostic.Require(attestation->dwVersion == 8, Stage::OutputVersion, attestation->dwVersion) &&
          diagnostic.Require(attestation->bResidentKey != FALSE, Stage::ResidentKey) &&
          diagnostic.Require(attestation->bPrfEnabled != FALSE, Stage::PrfEnabled) &&
          diagnostic.Require(attestation->dwUsedTransport == WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
                             Stage::InternalTransport, attestation->dwUsedTransport) &&
          diagnostic.Require(Protection(attestation->Extensions), Stage::TypedPolicy,
                             attestation->Extensions.cExtensions)) {
        const auto auth = View(attestation->pbAuthenticatorData, attestation->cbAuthenticatorData, 8192);
        const auto client_data = View(attestation->pbClientDataJSON, attestation->cbClientDataJSON, 1024);
        if (diagnostic.Require(auth.has_value(), Stage::AuthenticatorBuffer, attestation->cbAuthenticatorData) &&
            diagnostic.Require(client_data.has_value(), Stage::ClientBuffer, attestation->cbClientDataJSON) &&
            diagnostic.Require(check::Equal(*client_data, Text(*json)), Stage::ClientData,
                               attestation->cbClientDataJSON)) {
          result.public_key = check::Creation(*auth, rp_hash, result.id, &diagnostic);
          const auto count = check::Header(*auth, rp_hash, true);
          result.valid = result.public_key.has_value() && count.has_value();
          if (count) result.counter = *count;
        }
      }
      if (attestation->dwVersion >= 7) Wipe(attestation->pHmacSecret);
      api.WebAuthNFreeCredentialAttestation(attestation);
    }
    return result;
  }
  Outcome GetAssertion(GUID cancel_id) {
    Outcome result;
    const auto json = ClientData(false);
    if (!json || !public_key || id.empty()) return result;
    WEBAUTHN_CLIENT_DATA client{1, static_cast<DWORD>(json->size()),
                              const_cast<PBYTE>(Text(*json).data()), WEBAUTHN_HASH_ALGORITHM_SHA_256};
    WEBAUTHN_CREDENTIAL_EX credential{1, static_cast<DWORD>(id.size()), id.data(),
                                    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_CTAP_TRANSPORT_INTERNAL};
    PWEBAUTHN_CREDENTIAL_EX item = &credential;
    WEBAUTHN_CREDENTIAL_LIST allow{1, &item};
    WEBAUTHN_HMAC_SECRET_SALT prf_salt{32, salt.data(), 0, nullptr};
    WEBAUTHN_HMAC_SECRET_SALT_VALUES prf_values{&prf_salt, 0, nullptr};
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options{};
    options.dwVersion = 9;
    options.dwTimeoutMilliseconds = 60000;
    options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
    options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    options.pCancellationId = &cancel_id;
    options.pAllowCredentialList = &allow;
    options.pHmacSecretSaltValues = &prf_values;
    options.cbAuthenticatorId = static_cast<DWORD>(check::kAuthenticator.size());
    options.pbAuthenticatorId = const_cast<PBYTE>(check::kAuthenticator.data());
    PWEBAUTHN_ASSERTION assertion = nullptr;
    if (abort_request.load(std::memory_order_acquire)) {
      result.status = HRESULT_FROM_WIN32(ERROR_CANCELLED); return result;
    }
    result.entered = true;
    result.status = api.WebAuthNAuthenticatorGetAssertion(window, kRp, &client, &options, &assertion);
    if (assertion) {
      result.snapshot += " snapshot_version=" + std::to_string(assertion->dwVersion);
      if (result.status == S_OK && assertion->dwVersion == 6) {
        result.snapshot = " snapshot_evaluated=1 snapshot_version=6";
        result.snapshot += " snapshot_transport=" + std::to_string(assertion->dwUsedTransport) +
            " snapshot_credential_version=" + std::to_string(assertion->Credential.dwVersion);
      }
      if (result.status == S_OK && assertion->dwVersion == 6 &&
          assertion->dwUsedTransport == WEBAUTHN_CTAP_TRANSPORT_INTERNAL &&
          assertion->Credential.dwVersion == 1 && assertion->Credential.pwszCredentialType &&
          SameWide(assertion->Credential.pwszCredentialType, L"public-key")) {
        const auto returned_id = View(assertion->Credential.pbId, assertion->Credential.cbId, 1024);
        const auto returned_user = View(assertion->pbUserId, assertion->cbUserId, 32);
        const auto auth = View(assertion->pbAuthenticatorData, assertion->cbAuthenticatorData, 8192);
        const auto signature = View(assertion->pbSignature, assertion->cbSignature, 256);
        const auto client_data = View(assertion->pbClientDataJSON, assertion->cbClientDataJSON, 1024);
        const auto* prf = assertion->pHmacSecret;
        const auto secret = prf ? View(prf->pbFirst, prf->cbFirst, 32) : std::nullopt;
        result.snapshot += " snapshot_id_match=" + std::to_string(returned_id ? check::Equal(*returned_id, id) : -1) +
            " snapshot_user_match=" + std::to_string(returned_user ? check::Equal(*returned_user, user) : -1) +
            " snapshot_auth_match=" + std::to_string(auth ? check::Assertion(*auth, rp_hash, counter) : -1) +
            " snapshot_client_match=" + std::to_string(client_data ? check::Equal(*client_data, Text(*json)) : -1) +
            " snapshot_signature_length=" + std::to_string(assertion->cbSignature) +
            " snapshot_prf_first_length=" + std::to_string(prf ? int64_t(prf->cbFirst) : -1) +
            " snapshot_prf_first_pointer=" + std::to_string(prf ? prf->pbFirst != nullptr : -1) +
            " snapshot_prf_second_length=" + std::to_string(prf ? int64_t(prf->cbSecond) : -1) +
            " snapshot_prf_second_pointer=" + std::to_string(prf ? prf->pbSecond != nullptr : -1);
        if (returned_id && returned_user && auth && signature && client_data && secret &&
            check::ReplyMatches({*returned_id, *returned_user, *auth, *client_data, *signature, *secret,
                                 prf->cbSecond != 0 || prf->pbSecond != nullptr},
                                id, user, Text(*json), rp_hash, counter)) {
          const auto hash = Hash(Text(*json));
          if (hash) {
            std::vector<uint8_t> signed_data(auth->begin(), auth->end());
            signed_data.insert(signed_data.end(), hash->begin(), hash->end());
            result.valid = Verify(*public_key, signed_data, *signature);
            result.snapshot += " snapshot_signature_verified=" + std::to_string(result.valid);
            SecureZeroMemory(signed_data.data(), signed_data.size());
          }
        }
      }
      if (assertion->dwVersion >= 3) Wipe(assertion->pHmacSecret);
      api.WebAuthNFreeAssertion(assertion);
    }
    return result;
  }
  void Start(Action next) {
    if (attempt.busy || closing) return;
    if ((next == Create && (cleanup_only || stopped)) ||
        ((next == Readback || next == OsCancel || next == AppCancel) &&
         (stopped || !public_key || (next == Readback ? readback : !readback))) ||
        (next == Delete && (id.empty() || deleted || delete_started))) return;
    if (next == OsCancel && os_cancel) return;
    if (next == AppCancel && app_cancel) return;
    if (next != Delete && api.WebAuthNGetCancellationId(&cancellation) != S_OK) {
      stopped = true; Show(L"Cancellation ID unavailable. Stop; clean up any known credential."); return;
    }
    const auto begun = attempt.Begin(next == Create);
    if (!begun) return;
    token = *begun; action = next; cancelled = false; cancel_request_ok = true;
    if (next == Create) {
      std::vector<uint8_t> intent{'A','V','P','R','F','0','0','1'};
      intent.insert(intent.end(), user.begin(), user.end());
      intent.insert(intent.end(), salt.begin(), salt.end());
      if (!Save(L"creation-intent.bin", intent)) {
        attempt.Finish(token); stopped = true; Show(L"Intent write uncertain. No creation permitted."); return;
      }
    }
    if (next == Delete) delete_started = true;
    const std::string intent = "action=" + std::to_string(next) + " started=1\n";
    if (!Event(intent)) {
      attempt.Finish(token); stopped = true; Show(L"Receipt write failed. Stop; preserve the slot."); return;
    }
    outcome = Outcome{}; done.store(false); abort_request.store(false); started = GetTickCount64();
    Show(next == AppCancel ? L"Application-cancel check: cancellation will be requested after 1.5 seconds."
                           : L"Operation active. Cancel if the provider UI is unexpected. Enter PIN only in Windows UI.");
    const GUID request_id = cancellation;
    worker = std::thread([this, next, request_id] {
      Outcome result;
      if (next == Create) result = CreateCredential(request_id);
      else if (next == Delete) {
        result.entered = true;
        result.status = api.WebAuthNDeletePlatformCredential(static_cast<DWORD>(id.size()), id.data());
      } else result = GetAssertion(request_id);
      outcome = std::move(result);
      done.store(true, std::memory_order_release);
    });
  }
  void CancelRequest() {
    if (!attempt.busy || action == Delete || cancelled) return;
    attempt.Cancel(); // Invalidate locally before asking Windows to cancel.
    abort_request.store(true, std::memory_order_release);
    cancelled = true;
    const HRESULT result = api.WebAuthNCancelCurrentOperation(&cancellation);
    std::printf("cancel_requested=1 cancel_hresult=0x%08lx\n", static_cast<unsigned long>(result));
    cancel_request_ok = result == S_OK;
    if (!cancel_request_ok) stopped = true;
    Show(L"Cancellation requested. Waiting for the OS operation to finish; late success will be rejected.");
  }
  void Finish() {
    if (!attempt.busy || !done.load(std::memory_order_acquire)) return;
    worker.join();
    const bool current = attempt.Finish(token);
    bool accepted = current && outcome.valid;
    if (action == Create) {
      if (outcome.durable_id) id = std::move(outcome.id);
      if (accepted) { public_key = outcome.public_key; counter = outcome.counter; }
      else stopped = true;
    } else if (action == Readback) {
      readback = accepted;
      if (!accepted) stopped = true;
    } else if (action == OsCancel) {
      os_cancel = !cancelled && check::ObservedCancellation(
          outcome.entered, Cancelled(outcome.status), current, false, true);
      accepted = false;
      if (!os_cancel) stopped = true;
    } else if (action == AppCancel) {
      app_cancel = cancelled && !stopped && check::ObservedCancellation(
          outcome.entered, Cancelled(outcome.status), current, true, cancel_request_ok);
      accepted = false;
      if (!app_cancel) stopped = true;
    } else if (action == Delete) {
      deleted = outcome.status == S_OK;
      accepted = false;
      if (!deleted) stopped = true;
    }
    const bool late = !current && outcome.status == S_OK;
    const std::string message = "action=" + std::to_string(action) +
        " hresult=" + std::to_string(static_cast<uint32_t>(outcome.status)) +
        " api_entered=" + std::to_string(outcome.entered) +
        " validated=" + std::to_string(accepted) +
        " creation_failure_stage=" + std::to_string(static_cast<uint32_t>(outcome.creation.stage)) +
        " creation_detail=" + std::to_string(outcome.creation.detail) +
        " os_cancel_observed=" + std::to_string(os_cancel) +
        " app_cancel_observed=" + std::to_string(app_cancel) +
        " cancelled=" + std::to_string(cancelled || Cancelled(outcome.status)) +
        " late_success_rejected=" + std::to_string(late) +
        " platform_reported_deleted=" + std::to_string(deleted) +
        outcome.snapshot +
        " attribution_unresolved=1\n";
    std::printf("%s", message.c_str());
    std::fflush(stdout);
    if (!Event(message)) stopped = true;
    if (deleted && !Save(L"platform-reported-deleted.txt", Text("platform_reported_deleted=1\n")))
      stopped = true;
    if (closing) { DestroyWindow(window); return; }
    Show(deleted ? L"The platform reported deletion. No physical erasure or hardware qualification is claimed."
         : stopped ? L"Stopped / unsupported / uncertain. No further ceremonies. Delete only the recorded credential if available."
         : readback ? L"Readback validated. Run the two explicit cancellation cases, then delete this test credential."
         : L"Creation validated. Select Read back. Provider attribution remains unresolved.");
  }
};
Probe* current_probe = nullptr;
LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
  auto* probe = current_probe;
  if (!probe) return DefWindowProcW(window, message, wparam, lparam);
  switch (message) {
    case WM_COMMAND:
      if (HIWORD(wparam) == BN_CLICKED) {
        const unsigned action = LOWORD(wparam);
        if (action == Cancel) probe->CancelRequest();
        else if (action >= Create && action <= Delete) probe->Start(static_cast<Action>(action));
      }
      return 0;
    case WM_TIMER:
      if (wparam == kTimer) {
        if (probe->attempt.busy && probe->action == AppCancel && !probe->cancelled &&
            GetTickCount64() - probe->started >= 1500) probe->CancelRequest();
        // A first cancellation can race entry into the OS call. Reissue only
        // cancellation for the same ID until that worker has actually returned.
        if (probe->attempt.busy && probe->cancelled && probe->action != Delete &&
            !probe->done.load(std::memory_order_acquire))
          probe->api.WebAuthNCancelCurrentOperation(&probe->cancellation);
        probe->Finish();
      }
      return 0;
    case WM_CLOSE:
      if (probe->attempt.busy) {
        probe->closing = true;
        probe->CancelRequest();
        probe->Show(L"Closing requested. Waiting for the active operation; preserve the fixture slot if cleanup is incomplete.");
      } else DestroyWindow(window);
      return 0;
    case WM_DESTROY:
      KillTimer(window, kTimer); PostQuitMessage(0); return 0;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}
std::optional<Digest> ExpectedDigest(const wchar_t* text) {
  size_t length = 0;
  if (!text || FAILED(StringCchLengthW(text, 65, &length)) || length != 64) return std::nullopt;
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  const std::wstring_view value(text, length);
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
  Digest result{};
  for (size_t i = 0; i < result.size(); ++i) {
    unsigned byte = 0;
    for (wchar_t ch : value.substr(i * 2, 2)) {
      if (ch >= L'0' && ch <= L'9') byte = byte * 16 + static_cast<unsigned>(ch - L'0');
      else if (ch >= L'a' && ch <= L'f') byte = byte * 16 + static_cast<unsigned>(ch - L'a' + 10);
      else return std::nullopt;
    }
    result[i] = static_cast<uint8_t>(byte);
  }
  return result;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc != 1 && argc != 3) return 2;
  // SAFETY: the CRT supplies argc pointers and NUL-terminated argument strings.
#if defined(__clang__)
#pragma clang unsafe_buffer_usage begin
#endif
  const std::span arguments(argv, static_cast<size_t>(argc));
#if defined(__clang__)
#pragma clang unsafe_buffer_usage end
#endif
  Probe probe;
  probe.cleanup_only = argc == 3;
  std::optional<Digest> expected;
  if (probe.cleanup_only) {
    if (!SameWide(arguments[1], L"--cleanup") || !(expected = ExpectedDigest(arguments[2]))) return 2;
  }
  if (!probe.api.Ready()) { std::puts("status=api_unavailable required_api=9"); return 2; }
  std::array<wchar_t, 32768> executable{};
  const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
  if (!length || length >= executable.size()) return 2;
  const std::wstring path(executable.data(), length);
  const auto separator = path.find_last_of(L"\\/");
  if (separator == path.npos) return 2;
  probe.root = vf::Join(path.substr(0, separator), L"webauthn-credential-probe");
  if (!native::AbsolutePath(probe.root)) return 2;
  if (!probe.cleanup_only && !vf::Directory(probe.root)) {
    std::puts("status=slot_exists_or_unavailable no_creation=1"); return 3;
  }
  probe.directory = vf::OpenNode(probe.root, FILE_READ_ATTRIBUTES | READ_CONTROL,
                                FILE_SHARE_READ | FILE_SHARE_WRITE);
  if (!probe.directory || !vf::Ordinary(probe.directory.get(), true) ||
      !vf::PrivateACL(probe.directory.get())) return 3;
  vf::PrivateSecurity security;
  if (!security.attributes()) return 3;
  probe.lease.reset(CreateFileW(vf::Join(probe.root, L"lease").c_str(), GENERIC_READ | GENERIC_WRITE,
                               0, security.attributes(), OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!probe.lease || !vf::Ordinary(probe.lease.get(), false) || !vf::PrivateACL(probe.lease.get())) return 3;
  if (probe.cleanup_only) {
    const auto receipt_path = vf::Join(probe.root, L"credential.bin");
    probe.receipt_handle = vf::OpenNode(receipt_path, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ);
    LARGE_INTEGER size{};
    if (!probe.receipt_handle || !vf::Ordinary(probe.receipt_handle.get(), false) ||
        !vf::PrivateACL(probe.receipt_handle.get()) ||
        !GetFileSizeEx(probe.receipt_handle.get(), &size) || size.QuadPart < 11 || size.QuadPart > 1034)
      return 3;
    const auto digest = vf::HashHandle(probe.receipt_handle.get());
    if (!digest || digest != expected) return 3;
    LARGE_INTEGER beginning{};
    std::vector<uint8_t> receipt(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    if (!SetFilePointerEx(probe.receipt_handle.get(), beginning, nullptr, FILE_BEGIN) ||
        !ReadFile(probe.receipt_handle.get(), receipt.data(), static_cast<DWORD>(receipt.size()), &read, nullptr) ||
        read != receipt.size()) return 3;
    const DWORD terminal = GetFileAttributesW(vf::Join(probe.root, L"platform-reported-deleted.txt").c_str());
    if (terminal != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) return 3;
    const auto id = check::ReadCredentialReceipt(receipt);
    if (!id) return 3;
    probe.id = *id;
  } else {
    const auto rp = Hash(Text(check::kRp));
    if (!rp || !Random(probe.user) || !Random(probe.salt)) return 3;
    probe.rp_hash = *rp;
  }
  const HINSTANCE instance = GetModuleHandleW(nullptr);
  WNDCLASSW klass{};
  klass.lpfnWndProc = WindowProc;
  klass.hInstance = instance;
  klass.lpszClassName = kWindowClass;
  klass.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
  klass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
  if (!RegisterClassW(&klass)) return 3;
  current_probe = &probe;
  probe.window = CreateWindowExW(0, kWindowClass, L"SDK credential feasibility probe — diagnostic only",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 760, 360,
                                nullptr, nullptr, instance, nullptr);
  if (!probe.window) return 3;
  probe.label = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE,
                               18, 18, 706, 150, probe.window, nullptr, instance, nullptr);
  constexpr std::array<const wchar_t*, 6> labels{
      L"Create one", L"Read back", L"OS cancel check", L"App cancel check", L"Cancel active", L"Delete test credential"};
  for (size_t i = 0; i < probe.buttons.size(); ++i) {
    probe.buttons[i] = CreateWindowExW(0, L"BUTTON", labels[i], WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                      18 + static_cast<int>(i % 3) * 236, 190 + static_cast<int>(i / 3) * 42,
                                      222, 32, probe.window,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(Create + i)), instance, nullptr);
    if (!probe.buttons[i]) { DestroyWindow(probe.window); return 3; }
  }
  if (!probe.label || !SetTimer(probe.window, kTimer, 100, nullptr)) { DestroyWindow(probe.window); return 3; }
  probe.Show(probe.cleanup_only ? L"Cleanup-only mode. Only the executor-pinned credential receipt may be deleted."
      : L"Diagnostic exception: provider attribution is unresolved. The pinned ID matches a published AAGUID, which is not attestation.\nSelect Create once. Cancel in Windows if the provider UI is unexpected.\nUse no real account data. A PIN belongs only in the Windows dialog.");
  ShowWindow(probe.window, SW_SHOW);
  std::puts("status=ready attribution_unresolved=1 synthetic_only=1"); std::fflush(stdout);
  MSG message{};
  int terminal = 0;
  while ((terminal = static_cast<int>(GetMessageW(&message, nullptr, 0, 0))) > 0) {
    if (!IsDialogMessageW(probe.window, &message)) { TranslateMessage(&message); DispatchMessageW(&message); }
  }
  if (terminal < 0) { probe.CancelRequest(); if (probe.worker.joinable()) probe.worker.join(); return 3; }
  current_probe = nullptr;
  const bool passed = probe.readback && probe.os_cancel && probe.app_cancel && probe.deleted && !probe.stopped;
  std::printf("automated_checks_passed=%u platform_reported_deleted=%u attribution_unresolved=1 observations_required=1\n",
              static_cast<unsigned>(passed), static_cast<unsigned>(probe.deleted));
  if (passed) return 0;
  if (probe.deleted) return 2;
  return probe.cleanup_only || probe.attempt.creation_started ? 3 : 2;
}
