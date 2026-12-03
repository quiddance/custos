/* ABI fixture only. This memory backend does not encrypt or persist files.
 * Do not copy its storage implementation into a production adapter. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aven_crypto.h"

typedef struct {
  uint8_t current[16384], previous[16384], key[32], device[32], device_id[16];
  size_t current_len, previous_len;
  int acquired, created, mounted, has_device, fail_receipt;
} Fixture;

static uint32_t read_record(void* context,
                            uint32_t previous,
                            uint8_t* out,
                            size_t cap,
                            size_t* written) {
  Fixture* f = context;
  size_t size = previous ? f->previous_len : f->current_len;
  if (!size)
    return AVEN_NOT_FOUND;
  if (size > cap)
    return AVEN_INVALID;
  memcpy(out, previous ? f->previous : f->current, size);
  *written = size;
  return AVEN_OK;
}
static uint32_t commit(void* context,
                       const uint8_t* expected,
                       size_t expected_len,
                       const uint8_t* next,
                       size_t len) {
  Fixture* f = context;
  if (len > sizeof(f->current))
    return AVEN_INVALID;
  if (expected_len != f->current_len ||
      (expected_len &&
       (!expected || memcmp(expected, f->current, expected_len))))
    return AVEN_CONFLICT;
  memcpy(f->previous, f->current, f->current_len);
  f->previous_len = f->current_len;
  memcpy(f->current, next, len);
  f->current_len = len;
  return AVEN_OK;
}
static uint32_t backend(void* context,
                        uint32_t op,
                        const uint8_t* id,
                        const uint8_t* record,
                        size_t record_len,
                        const uint8_t* key,
                        size_t key_len,
                        uint8_t* out,
                        size_t capacity,
                        size_t* written) {
  Fixture* f = context;
  (void)id;
  (void)record;
  (void)record_len;
  *written = 0;
  switch (op) {
    case AVEN_BACKEND_ACQUIRE:
      if (f->acquired)
        return AVEN_BUSY;
      f->acquired = 1;
      return AVEN_OK;
    case AVEN_BACKEND_RELEASE:
      f->acquired = 0;
      return AVEN_OK;
    case AVEN_BACKEND_CREATE:
      if (key_len != 32)
        return AVEN_INVALID;
      if (f->created && memcmp(key, f->key, 32))
        return AVEN_IDENTITY_ERROR;
      memcpy(f->key, key, 32);
      f->created = 1;
      return AVEN_OK;
    case AVEN_BACKEND_OPEN: {
#ifdef _WIN32
      const char* path = "C:\\fixture-only\\verified-mount";
#else
      const char* path = "/fixture-only/verified-mount";
#endif
      if (!f->created || key_len != 32 || memcmp(f->key, key, 32))
        return AVEN_ADAPTER_ERROR;
      if (strlen(path) > capacity)
        return AVEN_INVALID;
      memcpy(out, path, strlen(path));
      *written = strlen(path);
      f->mounted = 1;
      return AVEN_OK;
    }
    case AVEN_BACKEND_SEAL:
      f->mounted = 0;
      return f->fail_receipt ? AVEN_BUSY : AVEN_OK;
    case AVEN_BACKEND_RECOVER:
      if (!f->created || key_len != 32 || memcmp(f->key, key, 32))
        return AVEN_ADAPTER_ERROR;
      f->mounted = 0;
      return AVEN_OK;
    default:
      return AVEN_UNAVAILABLE;
  }
}
static uint32_t keys(void* context,
                     uint32_t op,
                     const uint8_t* id,
                     uint8_t* secret) {
  Fixture* f = context;
  if (op == 2) {
    if (f->has_device)
      return AVEN_CONFLICT;
    memcpy(f->device_id, id, 16);
    memcpy(f->device, secret, 32);
    f->has_device = 1;
  } else {
    if (!f->has_device || memcmp(id, f->device_id, 16))
      return AVEN_UNAVAILABLE;
    memcpy(secret, f->device, 32);
  }
  return AVEN_OK;
}
static uint32_t command(AvenVault* v,
                        uint32_t op,
                        const char* password,
                        const char* aux) {
  AvenBuffer out = {0};
  uint32_t result = aven_crypto_command(
      v, op, (const uint8_t*)password, password ? strlen(password) : 0,
      (const uint8_t*)aux, aux ? strlen(aux) : 0, &out);
  if (result == AVEN_OK && (op == AVEN_UNLOCK || op == AVEN_UNLOCK_DEVICE))
    assert(out.len > 0);
  aven_crypto_buffer_free(&out);
  assert(!out.data && !out.len);
  return result;
}
int main(void) {
  const char *password = "a fixture passphrase only",
             *next = "another fixture passphrase";
  Fixture f = {0};
  AvenCallbacks callbacks = {1, &f, read_record, commit, backend, keys};
  AvenPrepared* prepared = NULL;
  AvenVault* vault = NULL;
  AvenBuffer kit = {0}, id = {0};
  assert(aven_crypto_abi_version() == 1);
  assert(aven_crypto_prepare(NULL, 5, &prepared) == AVEN_INVALID);
  assert(aven_crypto_prepare((const uint8_t*)password, strlen(password),
                             &prepared) == AVEN_OK);
  assert(aven_crypto_prepared_export(prepared, &kit, &kit) == AVEN_INVALID);
  assert(aven_crypto_prepared_export(prepared, &kit, &id) == AVEN_OK);
  assert(kit.len == 90 && id.len == 16);
  assert(aven_crypto_create(prepared, kit.data, kit.len, &callbacks, &vault) ==
         AVEN_OK);
  assert(aven_crypto_uses_hardware_authentication(NULL) == UINT32_MAX);
  assert(aven_crypto_uses_hardware_authentication(vault) == 0);
  aven_crypto_prepared_free(prepared);
  assert(aven_crypto_status(vault) == AVEN_LOCKED);
  assert(command(vault, AVEN_UNLOCK, "wrong password", NULL) ==
         AVEN_AUTHENTICATION);
  assert(command(vault, AVEN_ENROLL_DEVICE, password, NULL) == AVEN_OK);
  assert(command(vault, AVEN_CHANGE_PASSWORD, password, next) == AVEN_OK);
  assert(command(vault, AVEN_UNLOCK_DEVICE, NULL, NULL) == AVEN_OK);
  assert(command(vault, AVEN_BEGIN_LOCK, NULL, NULL) == AVEN_OK);
  f.fail_receipt = 1;
  assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_BUSY);
  assert(aven_crypto_status(vault) == AVEN_SEALING);
  f.fail_receipt = 0;
  assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_OK);
  aven_crypto_vault_free(vault);
  vault = NULL;
  assert(!f.acquired);
  assert(aven_crypto_load(id.data, &callbacks, &vault) == AVEN_OK);
  assert(aven_crypto_status(vault) == AVEN_RECOVERY_REQUIRED);
  assert(command(vault, AVEN_RECOVER_DEVICE, NULL, NULL) == AVEN_OK);
  assert(command(vault, AVEN_UNLOCK, next, NULL) == AVEN_OK);
  assert(command(vault, AVEN_BEGIN_LOCK, NULL, NULL) == AVEN_OK);
  assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_OK);
  aven_crypto_vault_free(vault);
  vault = NULL;
  assert(aven_crypto_load(id.data, &callbacks, &vault) == AVEN_OK);
  AvenBuffer recovered = {0};
  assert(aven_crypto_command(vault, AVEN_RECOVER_WITH_KIT,
                             (const uint8_t*)password, strlen(password),
                             kit.data, kit.len, &recovered) == AVEN_OK);
  aven_crypto_buffer_free(&recovered);
  assert(command(vault, AVEN_UNLOCK, password, NULL) == AVEN_OK);
  assert(command(vault, AVEN_BEGIN_LOCK, NULL, NULL) == AVEN_OK);
  assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_OK);
  aven_crypto_vault_free(vault);
  vault = NULL;
  f.current_len = 0;
  f.has_device = 0;
  assert(aven_crypto_restore(id.data, kit.data, kit.len,
                             (const uint8_t*)password, strlen(password),
                             &callbacks, &vault) == AVEN_OK);
  assert(command(vault, AVEN_UNLOCK, password, NULL) == AVEN_OK);
  assert(command(vault, AVEN_BEGIN_LOCK, NULL, NULL) == AVEN_OK);
  assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_OK);
  aven_crypto_vault_free(vault);
  aven_crypto_buffer_free(&kit);
  aven_crypto_buffer_free(&id);
  vault = NULL;
  prepared = NULL;
  const uint8_t passcode[] = "123456";
  assert(aven_crypto_validate_application_secret(passcode, 6) == AVEN_OK);
  assert(aven_crypto_validate_application_secret(passcode, 5) == AVEN_PASSWORD_POLICY);
  assert(aven_crypto_validate_application_secret(NULL, 1) == AVEN_INVALID);
  assert(aven_crypto_prepare(passcode, 6, &prepared) == AVEN_PASSWORD_POLICY);
  for (uint32_t policy = 1; policy <= 2; ++policy) {
    memset(&f, 0, sizeof(f));
    uint8_t selected_id[16] = {0};
    selected_id[0] = (uint8_t)(0x40 + policy);
    assert(aven_crypto_prepare_for_id(selected_id, 99, NULL, 0, &callbacks,
                                      &prepared) == AVEN_INVALID);
    if (policy == 2) {
      f.has_device = 1;
      assert(aven_crypto_prepare_for_id(selected_id, 2, NULL, 0, &callbacks,
                                        &prepared) == AVEN_CONFLICT);
      f.has_device = 0;
    }
    assert(aven_crypto_prepare_for_id(selected_id, policy,
                                      policy == 1 ? passcode : NULL,
                                      policy == 1 ? 6 : 0, &callbacks,
                                      &prepared) == AVEN_OK);
    assert(aven_crypto_prepared_export(prepared, &kit, &id) == AVEN_OK);
    assert(id.len == 16 && memcmp(id.data, selected_id, 16) == 0);
    assert(aven_crypto_create(prepared, kit.data, kit.len, &callbacks,
                              &vault) == AVEN_OK);
    aven_crypto_prepared_free(prepared);
    prepared = NULL;
    assert(command(vault, policy == 1 ? AVEN_UNLOCK : AVEN_UNLOCK_DEVICE,
                   policy == 1 ? "123456" : NULL, NULL) == AVEN_OK);
    assert(command(vault, AVEN_AUTHENTICATE, "incorrect", NULL) != AVEN_OK);
    assert(command(vault, policy == 1 ? AVEN_AUTHENTICATE : AVEN_AUTHENTICATE_DEVICE,
                   policy == 1 ? "123456" : NULL, NULL) == AVEN_OK);
    assert(aven_crypto_status(vault) == AVEN_UNLOCKED);
    assert(command(vault, AVEN_BEGIN_LOCK, NULL, NULL) == AVEN_OK);
    assert(command(vault, AVEN_AUTHENTICATE, "123456", NULL) == AVEN_STATE_ERROR);
    assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_OK);
    assert(aven_crypto_authentication_policy(vault) == (policy == 1 ? 1u : 3u));
    assert(command(vault, policy == 1 ? AVEN_CHANGE_APPLICATION_PASSWORD : AVEN_SET_APPLICATION_PASSWORD_DEVICE,
                   "123456", policy == 1 ? "654321" : NULL) == AVEN_OK);
    assert(aven_crypto_authentication_policy(vault) == 1u);
    assert(command(vault, AVEN_SET_DEVICE_AUTHENTICATION, policy == 1 ? "654321" : "123456", NULL)
           == (uint32_t)(policy == 1 ? AVEN_OK : AVEN_CONFLICT));
    assert(aven_crypto_authentication_policy(vault) == (policy == 1 ? 3u : 1u));
    AvenBuffer reset_out = {NULL, 0};
    assert(aven_crypto_command(vault, AVEN_RECOVER_APPLICATION_WITH_KIT,
                               passcode, 6, kit.data, kit.len, &reset_out) == AVEN_OK);
    aven_crypto_buffer_free(&reset_out);
    assert(command(vault, AVEN_UNLOCK, "123456", NULL) == AVEN_OK);
    assert(command(vault, AVEN_BEGIN_LOCK, NULL, NULL) == AVEN_OK);
    assert(command(vault, AVEN_FINISH_LOCK, NULL, NULL) == AVEN_OK);
    aven_crypto_vault_free(vault);
    vault = NULL;
    aven_crypto_buffer_free(&kit);
    aven_crypto_buffer_free(&id);
  }
  puts(
      "C ABI enrollment, device/password unlock, seal retry, restart and "
      "lost-metadata recovery passed");
  return 0;
}
