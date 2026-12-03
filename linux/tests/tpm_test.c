/* Synthetic TPM test. Including the source exposes only its internal transport
 * seam here; the production constructor always uses the local kernel TPM. */
#include "../aven_crypto_linux_hardware.c"
#include <assert.h>
#include <stdio.h>

uint32_t aven_crypto_retry_read(AvenJournal* j,const uint8_t id[16],AvenBuffer* out) {
  (void)j; (void)id; (void)out; return 5;
}
uint32_t aven_crypto_retry_cas(AvenJournal* j,const uint8_t id[16],const uint8_t* old,size_t n,const uint8_t* next,size_t m) {
  (void)j; (void)id; (void)old; (void)n; (void)next; (void)m; return 5;
}
void aven_crypto_buffer_free(AvenBuffer* b) { (void)b; }
int main(int argc,char** argv) {
  assert(argc==4);
  int directory=open(argv[1],O_DIRECTORY|O_RDONLY|O_CLOEXEC);
  assert(directory>=0);
  AvenLinuxTPM* self=NULL;
  assert(open_tpm(directory,(AvenJournal*)(uintptr_t)1,argv[2],&self)==0);
  uint8_t id[16]={1}, secret[32], readback[32]={0};
  for (size_t i=0;i<sizeof(secret);i++) secret[i]=(uint8_t)(i+1);
  AvenHardwareCallbacks cb=aven_linux_tpm_callbacks(self);
  assert(cb.key(cb.context,3,0,id,readback)==0 && readback[0]==1);
  assert(cb.key(cb.context,2,2,id,secret)==5);
  assert(cb.key(cb.context,2,1,id,secret)==0);
  assert(cb.key(cb.context,2,1,id,secret)==6);
  assert(cb.key(cb.context,1,1,id,readback)==0 && !memcmp(secret,readback,32));
  aven_linux_tpm_close(self); self=NULL;
  assert(open_tpm(directory,(AvenJournal*)(uintptr_t)1,argv[2],&self)==0);
  cb=aven_linux_tpm_callbacks(self);
  assert(cb.key(cb.context,1,1,id,readback)==0 && !memcmp(secret,readback,32));
  char name[38]; filename(id,name);
  assert(linkat(directory,name,directory,"hardlink",0)==0);
  assert(cb.key(cb.context,1,1,id,readback)==10);
  assert(unlinkat(directory,"hardlink",0)==0);
  assert(renameat(directory,name,directory,"saved")==0);
  assert(symlinkat("saved",directory,name)==0);
  assert(cb.key(cb.context,1,1,id,readback)!=0);
  assert(unlinkat(directory,name,0)==0);
  assert(renameat(directory,"saved",directory,name)==0);
  aven_linux_tpm_close(self); self=NULL;
  // The same sealed files cannot be opened by a different TPM seed.
  assert(open_tpm(directory,(AvenJournal*)(uintptr_t)1,argv[3],&self)==0);
  cb=aven_linux_tpm_callbacks(self);
  assert(cb.key(cb.context,1,1,id,readback)!=0);
  aven_linux_tpm_close(self); self=NULL;
  assert(fchmod(directory,0755)==0);
  assert(open_tpm(directory,(AvenJournal*)(uintptr_t)1,argv[2],&self)==10);
  close(directory);
  puts("TPM seal/unseal, restart, different-device, link, policy and permission checks passed.");
  return 0;
}
