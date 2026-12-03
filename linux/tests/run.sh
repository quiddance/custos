#!/bin/sh
set -eu
# Run in an isolated disposable environment; all state is synthetic.
work=${AVEN_TPM_TEST_DIR:?Set AVEN_TPM_TEST_DIR to an empty scratch directory}
mkdir -m 700 "$work/keys" "$work/tpm1" "$work/tpm2"
cc -std=c11 -Wall -Wextra -Werror -pedantic -Iinclude linux/tests/tpm_test.c \
  $(pkg-config --cflags --libs tss2-esys tss2-mu tss2-tctildr) -o "$work/tpm-test"
swtpm socket --tpm2 --tpmstate "dir=$work/tpm1" --server "type=unixio,path=$work/one.sock" --ctrl "type=unixio,path=$work/one.sock.ctrl" --flags not-need-init,startup-clear --daemon
swtpm socket --tpm2 --tpmstate "dir=$work/tpm2" --server "type=unixio,path=$work/two.sock" --ctrl "type=unixio,path=$work/two.sock.ctrl" --flags not-need-init,startup-clear --daemon
"$work/tpm-test" "$work/keys" "swtpm:path=$work/one.sock" "swtpm:path=$work/two.sock"
cc -std=c11 -Wall -Wextra -Werror -pedantic -Iinclude \
  $(pkg-config --cflags tss2-esys tss2-mu tss2-tctildr) \
  -c linux/aven_crypto_linux_hardware.c -o "$work/production.o"
