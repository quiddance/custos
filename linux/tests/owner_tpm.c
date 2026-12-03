/* Fixture-only transport: this object is never linked into a shipped owner. */
#define aven_linux_tpm_open production_tpm_open
#include "../aven_crypto_linux_hardware.c"
#undef aven_linux_tpm_open
uint32_t aven_linux_tpm_open(int fd, AvenJournal* journal, AvenLinuxTPM** out) {
  const char* transport = getenv("AVEN_TEST_TPM");
  return transport ? open_tpm(fd, journal, transport, out) : AVEN_UNAVAILABLE;
}
