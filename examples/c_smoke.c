/* ABI fixture only. This memory backend does not encrypt or persist files.
 * Do not copy its storage implementation into a production adapter. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "custos.h"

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
    return CUSTOS_NOT_FOUND;
  if (size > cap)
    return CUSTOS_INVALID;
  memcpy(out, previous ? f->previous : f->current, size);
  *written = size;
  return CUSTOS_OK;
}
static uint32_t commit(void* context,
                       const uint8_t* expected,
                       size_t expected_len,
                       const uint8_t* next,
                       size_t len) {
  Fixture* f = context;
  if (len > sizeof(f->current))
    return CUSTOS_INVALID;
  if (expected_len != f->current_len ||
      (expected_len &&
       (!expected || memcmp(expected, f->current, expected_len))))
    return CUSTOS_CONFLICT;
  memcpy(f->previous, f->current, f->current_len);
  f->previous_len = f->current_len;
  memcpy(f->current, next, len);
  f->current_len = len;
  return CUSTOS_OK;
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
    case CUSTOS_BACKEND_ACQUIRE:
      if (f->acquired)
        return CUSTOS_BUSY;
      f->acquired = 1;
      return CUSTOS_OK;
    case CUSTOS_BACKEND_RELEASE:
      f->acquired = 0;
      return CUSTOS_OK;
    case CUSTOS_BACKEND_CREATE:
      if (key_len != 32)
        return CUSTOS_INVALID;
      if (f->created && memcmp(key, f->key, 32))
        return CUSTOS_IDENTITY_ERROR;
      memcpy(f->key, key, 32);
      f->created = 1;
      return CUSTOS_OK;
    case CUSTOS_BACKEND_OPEN: {
#ifdef _WIN32
      const char* path = "C:\\fixture-only\\verified-mount";
#else
      const char* path = "/fixture-only/verified-mount";
#endif
      if (!f->created || key_len != 32 || memcmp(f->key, key, 32))
        return CUSTOS_ADAPTER_ERROR;
      if (strlen(path) > capacity)
        return CUSTOS_INVALID;
      memcpy(out, path, strlen(path));
      *written = strlen(path);
      f->mounted = 1;
      return CUSTOS_OK;
    }
    case CUSTOS_BACKEND_SEAL:
      f->mounted = 0;
      return f->fail_receipt ? CUSTOS_BUSY : CUSTOS_OK;
    case CUSTOS_BACKEND_RECOVER:
      if (!f->created || key_len != 32 || memcmp(f->key, key, 32))
        return CUSTOS_ADAPTER_ERROR;
      f->mounted = 0;
      return CUSTOS_OK;
    default:
      return CUSTOS_UNAVAILABLE;
  }
}
static uint32_t keys(void* context,
                     uint32_t op,
                     const uint8_t* id,
                     uint8_t* secret) {
  Fixture* f = context;
  if (op == 2) {
    if (f->has_device)
      return CUSTOS_CONFLICT;
    memcpy(f->device_id, id, 16);
    memcpy(f->device, secret, 32);
    f->has_device = 1;
  } else {
    if (!f->has_device || memcmp(id, f->device_id, 16))
      return CUSTOS_UNAVAILABLE;
    memcpy(secret, f->device, 32);
  }
  return CUSTOS_OK;
}
static uint32_t command(CustosVault* v,
                        uint32_t op,
                        const char* password,
                        const char* aux) {
  CustosBuffer out = {0};
  uint32_t result = custos_command(
      v, op, (const uint8_t*)password, password ? strlen(password) : 0,
      (const uint8_t*)aux, aux ? strlen(aux) : 0, &out);
  if (result == CUSTOS_OK && (op == CUSTOS_UNLOCK || op == CUSTOS_UNLOCK_DEVICE))
    assert(out.len > 0);
  custos_buffer_free(&out);
  assert(!out.data && !out.len);
  return result;
}
int main(void) {
  const char *password = "a fixture passphrase only",
             *next = "another fixture passphrase";
  Fixture f = {0};
  CustosCallbacks callbacks = {1, &f, read_record, commit, backend, keys};
  CustosPrepared* prepared = NULL;
  CustosVault* vault = NULL;
  CustosBuffer kit = {0}, id = {0};
  assert(custos_abi_version() == 1);
  assert(custos_prepare(NULL, 5, &prepared) == CUSTOS_INVALID);
  assert(custos_prepare((const uint8_t*)password, strlen(password),
                             &prepared) == CUSTOS_OK);
  assert(custos_prepared_export(prepared, &kit, &kit) == CUSTOS_INVALID);
  assert(custos_prepared_export(prepared, &kit, &id) == CUSTOS_OK);
  assert(kit.len == 90 && id.len == 16);
  assert(custos_create(prepared, kit.data, kit.len, &callbacks, &vault) ==
         CUSTOS_OK);
  assert(custos_uses_hardware_authentication(NULL) == UINT32_MAX);
  assert(custos_uses_hardware_authentication(vault) == 0);
  custos_prepared_free(prepared);
  assert(custos_status(vault) == CUSTOS_LOCKED);
  assert(command(vault, CUSTOS_UNLOCK, "wrong password", NULL) ==
         CUSTOS_AUTHENTICATION);
  assert(command(vault, CUSTOS_ENROLL_DEVICE, password, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_CHANGE_PASSWORD, password, next) == CUSTOS_OK);
  assert(command(vault, CUSTOS_UNLOCK_DEVICE, NULL, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_BEGIN_LOCK, NULL, NULL) == CUSTOS_OK);
  f.fail_receipt = 1;
  assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_BUSY);
  assert(custos_status(vault) == CUSTOS_SEALING);
  f.fail_receipt = 0;
  assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_OK);
  custos_vault_free(vault);
  vault = NULL;
  assert(!f.acquired);
  assert(custos_load(id.data, &callbacks, &vault) == CUSTOS_OK);
  assert(custos_status(vault) == CUSTOS_RECOVERY_REQUIRED);
  assert(command(vault, CUSTOS_RECOVER_DEVICE, NULL, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_UNLOCK, next, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_BEGIN_LOCK, NULL, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_OK);
  custos_vault_free(vault);
  vault = NULL;
  assert(custos_load(id.data, &callbacks, &vault) == CUSTOS_OK);
  CustosBuffer recovered = {0};
  assert(custos_command(vault, CUSTOS_RECOVER_WITH_KIT,
                             (const uint8_t*)password, strlen(password),
                             kit.data, kit.len, &recovered) == CUSTOS_OK);
  custos_buffer_free(&recovered);
  assert(command(vault, CUSTOS_UNLOCK, password, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_BEGIN_LOCK, NULL, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_OK);
  custos_vault_free(vault);
  vault = NULL;
  f.current_len = 0;
  f.has_device = 0;
  assert(custos_restore(id.data, kit.data, kit.len,
                             (const uint8_t*)password, strlen(password),
                             &callbacks, &vault) == CUSTOS_OK);
  assert(command(vault, CUSTOS_UNLOCK, password, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_BEGIN_LOCK, NULL, NULL) == CUSTOS_OK);
  assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_OK);
  custos_vault_free(vault);
  custos_buffer_free(&kit);
  custos_buffer_free(&id);
  vault = NULL;
  prepared = NULL;
  const uint8_t passcode[] = "123456";
  assert(custos_validate_application_secret(passcode, 6) == CUSTOS_OK);
  assert(custos_validate_application_secret(passcode, 5) == CUSTOS_PASSWORD_POLICY);
  assert(custos_validate_application_secret(NULL, 1) == CUSTOS_INVALID);
  assert(custos_prepare(passcode, 6, &prepared) == CUSTOS_PASSWORD_POLICY);
  for (uint32_t policy = 1; policy <= 2; ++policy) {
    memset(&f, 0, sizeof(f));
    uint8_t selected_id[16] = {0};
    selected_id[0] = (uint8_t)(0x40 + policy);
    assert(custos_prepare_for_id(selected_id, 99, NULL, 0, &callbacks,
                                      &prepared) == CUSTOS_INVALID);
    if (policy == 2) {
      f.has_device = 1;
      assert(custos_prepare_for_id(selected_id, 2, NULL, 0, &callbacks,
                                        &prepared) == CUSTOS_CONFLICT);
      f.has_device = 0;
    }
    assert(custos_prepare_for_id(selected_id, policy,
                                      policy == 1 ? passcode : NULL,
                                      policy == 1 ? 6 : 0, &callbacks,
                                      &prepared) == CUSTOS_OK);
    assert(custos_prepared_export(prepared, &kit, &id) == CUSTOS_OK);
    assert(id.len == 16 && memcmp(id.data, selected_id, 16) == 0);
    assert(custos_create(prepared, kit.data, kit.len, &callbacks,
                              &vault) == CUSTOS_OK);
    custos_prepared_free(prepared);
    prepared = NULL;
    assert(command(vault, policy == 1 ? CUSTOS_UNLOCK : CUSTOS_UNLOCK_DEVICE,
                   policy == 1 ? "123456" : NULL, NULL) == CUSTOS_OK);
    assert(command(vault, CUSTOS_AUTHENTICATE, "incorrect", NULL) != CUSTOS_OK);
    assert(command(vault, policy == 1 ? CUSTOS_AUTHENTICATE : CUSTOS_AUTHENTICATE_DEVICE,
                   policy == 1 ? "123456" : NULL, NULL) == CUSTOS_OK);
    assert(custos_status(vault) == CUSTOS_UNLOCKED);
    assert(command(vault, CUSTOS_BEGIN_LOCK, NULL, NULL) == CUSTOS_OK);
    assert(command(vault, CUSTOS_AUTHENTICATE, "123456", NULL) == CUSTOS_STATE_ERROR);
    assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_OK);
    assert(custos_authentication_policy(vault) == (policy == 1 ? 1u : 3u));
    assert(command(vault, policy == 1 ? CUSTOS_CHANGE_APPLICATION_PASSWORD : CUSTOS_SET_APPLICATION_PASSWORD_DEVICE,
                   "123456", policy == 1 ? "654321" : NULL) == CUSTOS_OK);
    assert(custos_authentication_policy(vault) == 1u);
    assert(command(vault, CUSTOS_SET_DEVICE_AUTHENTICATION, policy == 1 ? "654321" : "123456", NULL)
           == (uint32_t)(policy == 1 ? CUSTOS_OK : CUSTOS_CONFLICT));
    assert(custos_authentication_policy(vault) == (policy == 1 ? 3u : 1u));
    CustosBuffer reset_out = {NULL, 0};
    assert(custos_command(vault, CUSTOS_RECOVER_APPLICATION_WITH_KIT,
                               passcode, 6, kit.data, kit.len, &reset_out) == CUSTOS_OK);
    custos_buffer_free(&reset_out);
    assert(command(vault, CUSTOS_UNLOCK, "123456", NULL) == CUSTOS_OK);
    assert(command(vault, CUSTOS_BEGIN_LOCK, NULL, NULL) == CUSTOS_OK);
    assert(command(vault, CUSTOS_FINISH_LOCK, NULL, NULL) == CUSTOS_OK);
    custos_vault_free(vault);
    vault = NULL;
    custos_buffer_free(&kit);
    custos_buffer_free(&id);
  }
  puts(
      "C ABI enrollment, device/password unlock, seal retry, restart and "
      "lost-metadata recovery passed");
  return 0;
}
