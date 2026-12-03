#define _GNU_SOURCE
#include "custos_linux_hardware.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>

struct CustosLinuxTPM {
  int directory;
  CustosJournal* journal;
  TSS2_TCTI_CONTEXT* tcti;
  ESYS_CONTEXT* esys;
  ESYS_TR primary;
};
static void wipe(void* p, size_t n) { volatile unsigned char* v=p; while (n--) *v++=0; }
static uint32_t result(TSS2_RC rc) { return rc == 0 ? 0 : (rc & 0xffff) == TPM2_RC_LOCKOUT ? 22 : 5; }
static void filename(const uint8_t id[16], char name[38]) {
  const char* hex="0123456789abcdef";
  for (size_t i=0;i<16;i++) { name[2*i]=hex[id[i]>>4]; name[2*i+1]=hex[id[i]&15]; }
  memcpy(name+32,".tpm",5);
}
static int private_file(int fd) {
  struct stat st;
  return fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_uid==getuid()
    && (st.st_mode & 0777)==0600 && st.st_nlink==1 && st.st_size<=4096;
}
static TSS2_RC session(CustosLinuxTPM* self, TPMA_SESSION flags, ESYS_TR* out) {
  TPMT_SYM_DEF symmetric={.algorithm=TPM2_ALG_AES,.keyBits.aes=128,.mode.aes=TPM2_ALG_CFB};
  TSS2_RC rc=Esys_StartAuthSession(self->esys,self->primary,ESYS_TR_NONE,
    ESYS_TR_NONE,ESYS_TR_NONE,ESYS_TR_NONE,NULL,TPM2_SE_HMAC,&symmetric,TPM2_ALG_SHA256,out);
  if (!rc) rc=Esys_TRSess_SetAttributes(self->esys,*out,flags|TPMA_SESSION_CONTINUESESSION,0xff);
  return rc;
}
static uint32_t store(CustosLinuxTPM* self, const uint8_t id[16], const uint8_t key[32]) {
  char name[38]; filename(id,name);
  int fd=openat(self->directory,name,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);
  if (fd<0) return errno==EEXIST ? 6 : 5;
  // An interrupted file is retained. Enrollment never reuses or overwrites IDs.
  uint32_t code=5;
  TPM2B_SENSITIVE_CREATE sensitive={0};
  sensitive.sensitive.data.size=32;
  memcpy(sensitive.sensitive.data.buffer,key,32);
  TPM2B_PUBLIC public={0};
  public.publicArea.type=TPM2_ALG_KEYEDHASH;
  public.publicArea.nameAlg=TPM2_ALG_SHA256;
  public.publicArea.objectAttributes=TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_USERWITHAUTH;
  public.publicArea.parameters.keyedHashDetail.scheme.scheme=TPM2_ALG_NULL;
  TPM2B_DATA outside={0}; TPML_PCR_SELECTION pcr={0};
  TPM2B_PRIVATE* private_out=NULL; TPM2B_PUBLIC* public_out=NULL;
  ESYS_TR auth=ESYS_TR_NONE;
  TSS2_RC rc=session(self,TPMA_SESSION_DECRYPT|TPMA_SESSION_ENCRYPT,&auth);
  if (!rc) rc=Esys_Create(self->esys,self->primary,auth,ESYS_TR_NONE,ESYS_TR_NONE,
    &sensitive,&public,&outside,&pcr,&private_out,&public_out,NULL,NULL,NULL);
  wipe(&sensitive,sizeof(sensitive));
  if (!rc) {
    uint8_t bytes[4096]={0}; size_t size=24;
    memcpy(bytes,"AVTPM001",8); memcpy(bytes+8,id,16);
    rc=Tss2_MU_TPM2B_PUBLIC_Marshal(public_out,bytes,sizeof(bytes),&size);
    if (!rc) rc=Tss2_MU_TPM2B_PRIVATE_Marshal(private_out,bytes,sizeof(bytes),&size);
    if (!rc && private_file(fd)) {
      size_t written=0;
      while (written<size) {
        ssize_t n=write(fd,bytes+written,size-written);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) break;
        written+=(size_t)n;
      }
      if (written==size && fsync(fd)==0 && fsync(self->directory)==0) code=0;
    }
    wipe(bytes,sizeof(bytes));
  }
  if (rc) code=result(rc);
  if (auth!=ESYS_TR_NONE) Esys_FlushContext(self->esys,auth);
  Esys_Free(private_out); Esys_Free(public_out); close(fd);
  return code;
}
static uint32_t load(CustosLinuxTPM* self, const uint8_t id[16], uint8_t key[32]) {
  char name[38]; filename(id,name);
  int fd=openat(self->directory,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
  if (fd<0) return 5;
  if (!private_file(fd)) { close(fd); return 10; }
  uint8_t bytes[4096]; size_t size=0;
  while (size<sizeof(bytes)) {
    ssize_t n=read(fd,bytes+size,sizeof(bytes)-size);
    if (n<0 && errno==EINTR) continue;
    if (n<0) { close(fd); return 5; }
    if (!n) break;
    size+=(size_t)n;
  }
  close(fd);
  if (size<24 || memcmp(bytes,"AVTPM001",8) || memcmp(bytes+8,id,16)) return 10;
  TPM2B_PUBLIC public={0}; TPM2B_PRIVATE private={0}; size_t offset=24;
  TSS2_RC rc=Tss2_MU_TPM2B_PUBLIC_Unmarshal(bytes,size,&offset,&public);
  if (!rc) rc=Tss2_MU_TPM2B_PRIVATE_Unmarshal(bytes,size,&offset,&private);
  if (rc || offset!=size || public.publicArea.type!=TPM2_ALG_KEYEDHASH
      || public.publicArea.nameAlg!=TPM2_ALG_SHA256
      || public.publicArea.objectAttributes!=(TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_USERWITHAUTH)
      || public.publicArea.authPolicy.size!=0) return 10;
  ESYS_TR object=ESYS_TR_NONE, auth=ESYS_TR_NONE;
  rc=Esys_Load(self->esys,self->primary,ESYS_TR_PASSWORD,ESYS_TR_NONE,ESYS_TR_NONE,&private,&public,&object);
  TPM2B_SENSITIVE_DATA* plain=NULL;
  if (!rc) rc=session(self,TPMA_SESSION_ENCRYPT,&auth);
  if (!rc) rc=Esys_Unseal(self->esys,object,auth,ESYS_TR_NONE,ESYS_TR_NONE,&plain);
  uint32_t code=result(rc);
  if (!rc) {
    if (!plain || plain->size!=32) code=10;
    else memcpy(key,plain->buffer,32);
  }
  if (plain) { wipe(plain,sizeof(*plain)); Esys_Free(plain); }
  if (auth!=ESYS_TR_NONE) Esys_FlushContext(self->esys,auth);
  if (object!=ESYS_TR_NONE) Esys_FlushContext(self->esys,object);
  return code;
}
static uint32_t key_callback(void* raw,uint32_t operation,uint32_t protection,const uint8_t* id,uint8_t* key) {
  if (!raw || !id || !key) return 10;
  if (operation==3) { key[0]=1; return 0; }
  if (protection!=1) return 5;
  if (operation==1) return load(raw,id,key);
  if (operation==2) return store(raw,id,key);
  return 10;
}
static uint32_t read_callback(void* raw,const uint8_t* epoch,uint8_t* out,size_t capacity,size_t* written) {
  if (!raw || !epoch || !out || !written) return 10;
  *written=0; CustosBuffer buffer={0};
  uint32_t code=custos_retry_read(((CustosLinuxTPM*)raw)->journal,epoch,&buffer);
  if (!code) {
    if (buffer.len>capacity || (buffer.len && !buffer.data)) code=10;
    else { memcpy(out,buffer.data,buffer.len); *written=buffer.len; }
  }
  custos_buffer_free(&buffer);
  return code;
}
static uint32_t cas_callback(void* raw,const uint8_t* epoch,const uint8_t* old,size_t old_len,const uint8_t* next,size_t next_len) {
  if (!raw || !epoch) return 10;
  return custos_retry_cas(((CustosLinuxTPM*)raw)->journal,epoch,old,old_len,next,next_len);
}
void custos_linux_tpm_close(CustosLinuxTPM* self) {
  if (!self) return;
  if (self->esys && self->primary!=ESYS_TR_NONE) Esys_FlushContext(self->esys,self->primary);
  Esys_Finalize(&self->esys); Tss2_TctiLdr_Finalize(&self->tcti);
  if (self->directory>=0) close(self->directory);
  free(self);
}
static uint32_t open_tpm(int directory,CustosJournal* journal,const char* transport,CustosLinuxTPM** out) {
  if (!out || *out || !journal) return 10;
  struct stat st;
  if (fstat(directory,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=getuid() || (st.st_mode & 0777)!=0700) return 10;
  CustosLinuxTPM* self=calloc(1,sizeof(*self));
  if (!self) return 5;
  self->directory=fcntl(directory,F_DUPFD_CLOEXEC,0); self->journal=journal; self->primary=ESYS_TR_NONE;
  if (self->directory<0) { free(self); return 5; }
  TSS2_RC rc=Tss2_TctiLdr_Initialize(transport,&self->tcti);
  if (!rc) rc=Esys_Initialize(&self->esys,self->tcti,NULL);
  TPM2B_SENSITIVE_CREATE sensitive={0}; TPM2B_PUBLIC public={0};
  public.publicArea.type=TPM2_ALG_RSA; public.publicArea.nameAlg=TPM2_ALG_SHA256;
  public.publicArea.objectAttributes=TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_SENSITIVEDATAORIGIN|TPMA_OBJECT_USERWITHAUTH|TPMA_OBJECT_RESTRICTED|TPMA_OBJECT_DECRYPT;
  public.publicArea.parameters.rsaDetail.symmetric.algorithm=TPM2_ALG_AES;
  public.publicArea.parameters.rsaDetail.symmetric.keyBits.aes=128;
  public.publicArea.parameters.rsaDetail.symmetric.mode.aes=TPM2_ALG_CFB;
  public.publicArea.parameters.rsaDetail.scheme.scheme=TPM2_ALG_NULL;
  public.publicArea.parameters.rsaDetail.keyBits=2048;
  TPM2B_DATA outside={0}; TPML_PCR_SELECTION pcr={0};
  if (!rc) rc=Esys_CreatePrimary(self->esys,ESYS_TR_RH_OWNER,ESYS_TR_PASSWORD,ESYS_TR_NONE,ESYS_TR_NONE,&sensitive,&public,&outside,&pcr,&self->primary,NULL,NULL,NULL,NULL);
  if (rc) { uint32_t code=result(rc); custos_linux_tpm_close(self); return code; }
  *out=self; return 0;
}
uint32_t custos_linux_tpm_open(int directory,CustosJournal* journal,CustosLinuxTPM** out) {
  return open_tpm(directory,journal,"device:/dev/tpmrm0",out);
}
CustosHardwareCallbacks custos_linux_tpm_callbacks(CustosLinuxTPM* self) {
  CustosHardwareCallbacks callbacks={1,self,key_callback,read_callback,cas_callback}; return callbacks;
}
