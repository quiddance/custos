/* Reuse the storage fixture and run its legacy compatibility checks too. */
#define main legacy_smoke
#include "c_smoke.c"
#undef main

typedef struct {
  uint8_t id[16], key[32];
  uint32_t protection;
} HardwareSlot;
typedef struct { uint8_t epoch[16], bytes[1024]; size_t len; } RetrySlot;
typedef struct {
  HardwareSlot keys[16]; RetrySlot retries[16];
  size_t key_count, retry_count;
  uint32_t failure, fail_write;
} HardwareFixture;
static uint32_t hardware_key(void* raw,uint32_t operation,uint32_t protection,const uint8_t* id,uint8_t* key) {
  HardwareFixture* f=raw;
  if (operation==3) { key[0]=7; return 0; }
  if (operation==2) {
    for (size_t i=0;i<f->key_count;i++) if (!memcmp(id,f->keys[i].id,16)) return 6;
    assert(f->key_count<16); HardwareSlot* s=&f->keys[f->key_count++];
    memcpy(s->id,id,16); memcpy(s->key,key,32); s->protection=protection;
    return 0;
  }
  if (f->failure) return f->failure;
  for (size_t i=0;i<f->key_count;i++) if (!memcmp(id,f->keys[i].id,16) && f->keys[i].protection==protection) {
    memcpy(key,f->keys[i].key,32); return 0;
  }
  return 5;
}
static uint32_t retry_read(void* raw,const uint8_t* id,uint8_t* out,size_t cap,size_t* count) {
  HardwareFixture* f=raw; *count=0;
  for (size_t i=0;i<f->retry_count;i++) if (!memcmp(id,f->retries[i].epoch,16)) {
    RetrySlot* s=&f->retries[i]; if (s->len>cap) return 10;
    memcpy(out,s->bytes,s->len); *count=s->len; return 0;
  }
  return 2;
}
static uint32_t retry_cas(void* raw,const uint8_t* id,const uint8_t* old,size_t old_len,const uint8_t* next,size_t next_len) {
  HardwareFixture* f=raw; if (next_len>1024) return 10;
  if (f->fail_write && !--f->fail_write) return CUSTOS_ADAPTER_ERROR;
  RetrySlot* slot=NULL;
  for (size_t i=0;i<f->retry_count;i++) if (!memcmp(id,f->retries[i].epoch,16)) slot=&f->retries[i];
  if (slot) {
    if (!old || slot->len!=old_len || memcmp(slot->bytes,old,old_len)) return 6;
  } else {
    if (old) return 6;
    assert(f->retry_count<16); slot=&f->retries[f->retry_count++]; memcpy(slot->epoch,id,16);
  }
  memcpy(slot->bytes,next,next_len); slot->len=next_len; return 0;
}
static uint32_t hardware_command(CustosVault* vault,CustosHardwareCallbacks* hw,CustosHardwareRequest* req,const char* secret,const uint8_t* extra,size_t extra_len) {
  CustosBuffer out={0};
  uint32_t code=custos_hardware_command(vault,hw,req,(const uint8_t*)secret,secret?strlen(secret):0,extra,extra_len,&out);
  if (!code && req->operation==2) assert(out.len>0);
  custos_buffer_free(&out); return code;
}
static void portable_smoke(void) {
  const uint8_t id[16] = { 81 };
  const uint8_t password[] = "a portable test phrase";
  const uint8_t next[] = "a different test phrase";
  const uint8_t pin[] = "123456789012";
  Fixture storage = {0};
  HardwareFixture retries = {0};
  CustosCallbacks io = {1, &storage, read_record, commit, backend, keys};
  CustosHardwareCallbacks cb = {1, &retries, NULL, retry_read, retry_cas};
  CustosBuffer kit = {0}, returned = {0}, out = {0};
  CustosPrepared* prepared = NULL;
  CustosVault* v = NULL;
  uint64_t wait = 0;
  assert(custos_validate_portable_password(pin, sizeof(pin)-1) == CUSTOS_PASSWORD_POLICY);
  assert(custos_prepare_portable(id, pin, 6, &cb, &prepared) == CUSTOS_PASSWORD_POLICY);
  assert(prepared == NULL && retries.retry_count == 0);
  assert(!custos_prepare_portable(id, password, sizeof(password)-1, &cb, &prepared));
  assert(!custos_prepared_export(prepared, &kit, &returned));
  assert(returned.len == 16 && !memcmp(id, returned.data, 16));
  assert(!custos_create(prepared, kit.data, kit.len, &io, &v));
  custos_prepared_free(prepared);
  assert(custos_uses_hardware_authentication(v) == 0);
  retries.fail_write=2;
  assert(custos_portable_command(v,&cb,90,2,password,sizeof(password)-1,NULL,0,&out) != 0);
  assert(!storage.mounted && !out.data && custos_status(v)==CUSTOS_LOCKED);
  retries.fail_write=2;
  assert(custos_portable_command(v,&cb,92,5,password,sizeof(password)-1,next,sizeof(next)-1,&out) != 0);
  assert(!custos_portable_command(v,&cb,96,2,password,sizeof(password)-1,NULL,0,&out));
  custos_buffer_free(&out);
  assert(!command(v,CUSTOS_BEGIN_LOCK,NULL,NULL));
  assert(!command(v,CUSTOS_FINISH_LOCK,NULL,NULL));
  assert(custos_portable_command(v,&cb,100,2,pin,6,NULL,0,&out) == CUSTOS_AUTHENTICATION);
  assert(!out.data && !storage.mounted);
  custos_vault_free(v);
  v = NULL;
  assert(!custos_load(id,&io,&v));
  assert(!custos_portable_wait(v,&cb,100,&wait) && wait == 1);
  assert(custos_portable_command(v,&cb,100,1,password,sizeof(password)-1,NULL,0,&out) == 20);
  assert(!custos_portable_command(v,&cb,101,1,password,sizeof(password)-1,NULL,0,&out));
  assert(!custos_portable_command(v,&cb,102,2,password,sizeof(password)-1,NULL,0,&out));
  assert(out.len && storage.mounted);
  custos_buffer_free(&out);
  assert(!custos_portable_command(v,&cb,103,13,password,sizeof(password)-1,NULL,0,&out));
  assert(!command(v,CUSTOS_BEGIN_LOCK,NULL,NULL));
  assert(!command(v,CUSTOS_FINISH_LOCK,NULL,NULL));
  assert(custos_portable_command(v,&cb,104,5,password,sizeof(password)-1,pin,6,&out) == CUSTOS_PASSWORD_POLICY);
  assert(!custos_portable_command(v,&cb,105,5,password,sizeof(password)-1,next,sizeof(next)-1,&out));
  assert(custos_portable_command(v,&cb,106,2,password,sizeof(password)-1,NULL,0,&out) == CUSTOS_AUTHENTICATION);
  RetrySlot *slot = &retries.retries[0];
  const char* unknown = "{\"version\":2}";
  memcpy(slot->bytes,unknown,strlen(unknown));
  slot->len = strlen(unknown);
  const Fixture saved = storage;
  assert(custos_portable_command(v,&cb,108,12,password,sizeof(password)-1,kit.data,kit.len,&out) != 0);
  assert(!memcmp(storage.current,saved.current,saved.current_len) && storage.current_len==saved.current_len);
  assert(slot->len==strlen(unknown) && !memcmp(slot->bytes,unknown,slot->len));
  retries.retry_count = 0;
  assert(custos_portable_wait(v,&cb,110,&wait) == 23);
  assert(custos_portable_command(v,&cb,110,1,next,sizeof(next)-1,NULL,0,&out) == 23);
  assert(custos_portable_command(v,&cb,110,12,password,sizeof(password)-1,kit.data,3,&out) != 0);
  assert(retries.retry_count == 0);
  assert(!custos_portable_command(v,&cb,111,12,password,sizeof(password)-1,kit.data,kit.len,&out));
  assert(!custos_portable_command(v,&cb,112,2,password,sizeof(password)-1,NULL,0,&out));
  assert(out.len && storage.mounted && !retries.key_count);
  custos_buffer_free(&out);
  assert(!command(v,CUSTOS_BEGIN_LOCK,NULL,NULL));
  assert(!command(v,CUSTOS_FINISH_LOCK,NULL,NULL));
  custos_buffer_free(&kit);
  custos_buffer_free(&returned);
  custos_vault_free(v);
}

int main(void) {
  portable_smoke();
  assert(legacy_smoke()==0);
  for (uint32_t mode=1;mode<=3;mode++) {
    Fixture storage={0}; HardwareFixture hw={0}; uint8_t id[16]={1}; id[1]=(uint8_t)mode;
    CustosCallbacks callbacks={1,&storage,read_record,commit,backend,keys};
    CustosHardwareCallbacks hardware={1,&hw,hardware_key,retry_read,retry_cas};
    CustosHardwareRequest req={0}; req.mode=mode; req.presence=2;
    req.failures_before_fallback=3; req.initial_delay_seconds=1; req.maximum_delay_seconds=8; req.now_seconds=100;
    const char* password=mode==2?NULL:"123456";
    CustosPrepared* prepared=NULL; CustosVault* vault=NULL; CustosBuffer kit={0}, returned_id={0};
    assert(custos_prepare_hardware(id,&req,(const uint8_t*)password,password?6:0,&hardware,&prepared)==0);
    assert(custos_prepared_export(prepared,&kit,&returned_id)==0);
    assert(custos_create(prepared,kit.data,kit.len,&callbacks,&vault)==0);
    assert(custos_uses_hardware_authentication(NULL)==UINT32_MAX);
    assert(custos_uses_hardware_authentication(vault)==1);
    CustosBuffer rejected = {0};
    assert(custos_portable_command(vault,&hardware,1,12,(const uint8_t*)"strong password",15,
                                   kit.data,kit.len,&rejected)==CUSTOS_UNAVAILABLE);
    custos_prepared_free(prepared);
    CustosHardwareAvailability state={0};
    assert(custos_hardware_availability(vault,&hardware,100,&state)==0);
    assert(state.mode==mode && state.password_enabled==(uint32_t)(mode!=2));
    if (mode==1) {
      req.operation=2; req.credential=2; hw.failure=12;
      assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==12);
      assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==20);
      req.now_seconds=101; assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==12);
      req.now_seconds=103; assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==12);
      assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==21);
      assert(custos_hardware_availability(vault,&hardware,103,&state)==0 && state.fallback_required);
      hw.failure=0;
    }
    req.operation=2; req.credential=mode==2?2:1;
    assert(hardware_command(vault,&hardware,&req,password,NULL,0)==0);
    req.operation=3; assert(hardware_command(vault,&hardware,&req,password,NULL,0)==0);
    assert(command(vault,CUSTOS_BEGIN_LOCK,NULL,NULL)==0 && command(vault,CUSTOS_FINISH_LOCK,NULL,NULL)==0);
    custos_vault_free(vault); vault=NULL;
    assert(custos_load(id,&callbacks,&vault)==0);
    req.operation=9;
    assert(hardware_command(vault,&hardware,&req,password,NULL,0)==0);
    assert(command(vault,CUSTOS_BEGIN_LOCK,NULL,NULL)==0 && command(vault,CUSTOS_FINISH_LOCK,NULL,NULL)==0);
    custos_vault_free(vault); vault=NULL;
    /* Lost metadata and lost device keys: the kit authorizes new hardware. */
    storage.current_len=0; hw.key_count=0; hw.retry_count=0;
    req.mode=3;
    assert(custos_restore_hardware(id,kit.data,kit.len,&req,(const uint8_t*)"654321",6,&callbacks,&hardware,&vault)==0);
    req.operation=2; req.credential=1;
    assert(hardware_command(vault,&hardware,&req,"654321",NULL,0)==0);
    assert(command(vault,CUSTOS_BEGIN_LOCK,NULL,NULL)==0 && command(vault,CUSTOS_FINISH_LOCK,NULL,NULL)==0);
    custos_vault_free(vault); custos_buffer_free(&kit); custos_buffer_free(&returned_id);
  }
  puts("Hardware C ABI modes, fallback, cooldown and recovery passed.");
  return 0;
}
