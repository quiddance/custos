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
  uint32_t failure;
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
static uint32_t hardware_command(AvenVault* vault,AvenHardwareCallbacks* hw,AvenHardwareRequest* req,const char* secret,const uint8_t* extra,size_t extra_len) {
  AvenBuffer out={0};
  uint32_t code=aven_crypto_hardware_command(vault,hw,req,(const uint8_t*)secret,secret?strlen(secret):0,extra,extra_len,&out);
  if (!code && req->operation==2) assert(out.len>0);
  aven_crypto_buffer_free(&out); return code;
}
int main(void) {
  assert(legacy_smoke()==0);
  for (uint32_t mode=1;mode<=3;mode++) {
    Fixture storage={0}; HardwareFixture hw={0}; uint8_t id[16]={1}; id[1]=(uint8_t)mode;
    AvenCallbacks callbacks={1,&storage,read_record,commit,backend,keys};
    AvenHardwareCallbacks hardware={1,&hw,hardware_key,retry_read,retry_cas};
    AvenHardwareRequest req={0}; req.mode=mode; req.presence=2;
    req.failures_before_fallback=3; req.initial_delay_seconds=1; req.maximum_delay_seconds=8; req.now_seconds=100;
    const char* password=mode==2?NULL:"123456";
    AvenPrepared* prepared=NULL; AvenVault* vault=NULL; AvenBuffer kit={0}, returned_id={0};
    assert(aven_crypto_prepare_hardware(id,&req,(const uint8_t*)password,password?6:0,&hardware,&prepared)==0);
    assert(aven_crypto_prepared_export(prepared,&kit,&returned_id)==0);
    assert(aven_crypto_create(prepared,kit.data,kit.len,&callbacks,&vault)==0);
    assert(aven_crypto_uses_hardware_authentication(NULL)==UINT32_MAX);
    assert(aven_crypto_uses_hardware_authentication(vault)==1);
    aven_crypto_prepared_free(prepared);
    AvenHardwareAvailability state={0};
    assert(aven_crypto_hardware_availability(vault,&hardware,100,&state)==0);
    assert(state.mode==mode && state.password_enabled==(uint32_t)(mode!=2));
    if (mode==1) {
      req.operation=2; req.credential=2; hw.failure=12;
      assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==12);
      assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==20);
      req.now_seconds=101; assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==12);
      req.now_seconds=103; assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==12);
      assert(hardware_command(vault,&hardware,&req,NULL,NULL,0)==21);
      assert(aven_crypto_hardware_availability(vault,&hardware,103,&state)==0 && state.fallback_required);
      hw.failure=0;
    }
    req.operation=2; req.credential=mode==2?2:1;
    assert(hardware_command(vault,&hardware,&req,password,NULL,0)==0);
    req.operation=3; assert(hardware_command(vault,&hardware,&req,password,NULL,0)==0);
    assert(command(vault,AVEN_BEGIN_LOCK,NULL,NULL)==0 && command(vault,AVEN_FINISH_LOCK,NULL,NULL)==0);
    aven_crypto_vault_free(vault); vault=NULL;
    assert(aven_crypto_load(id,&callbacks,&vault)==0);
    req.operation=9;
    assert(hardware_command(vault,&hardware,&req,password,NULL,0)==0);
    assert(command(vault,AVEN_BEGIN_LOCK,NULL,NULL)==0 && command(vault,AVEN_FINISH_LOCK,NULL,NULL)==0);
    aven_crypto_vault_free(vault); vault=NULL;
    /* Lost metadata and lost device keys: the kit authorizes new hardware. */
    storage.current_len=0; hw.key_count=0; hw.retry_count=0;
    req.mode=3;
    assert(aven_crypto_restore_hardware(id,kit.data,kit.len,&req,(const uint8_t*)"654321",6,&callbacks,&hardware,&vault)==0);
    req.operation=2; req.credential=1;
    assert(hardware_command(vault,&hardware,&req,"654321",NULL,0)==0);
    assert(command(vault,AVEN_BEGIN_LOCK,NULL,NULL)==0 && command(vault,AVEN_FINISH_LOCK,NULL,NULL)==0);
    aven_crypto_vault_free(vault); aven_crypto_buffer_free(&kit); aven_crypto_buffer_free(&returned_id);
  }
  puts("Hardware C ABI modes, fallback, cooldown and recovery passed.");
  return 0;
}
