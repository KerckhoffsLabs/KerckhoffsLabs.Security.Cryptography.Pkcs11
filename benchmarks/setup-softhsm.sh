#!/bin/bash
# Creates a throwaway SoftHSMv2 config + token directory for the benchmarks. Never touches the user's
# own SoftHSM configuration: everything lives under the directory given as $1.
#   setup-softhsm.sh <dir>     (reads PKCS11_BENCH_PIN and PKCS11_BENCH_SO_PIN from the environment)
set -euo pipefail
dir="${1:?usage: setup-softhsm.sh <dir>}"
: "${PKCS11_BENCH_PIN:?set PKCS11_BENCH_PIN}"
: "${PKCS11_BENCH_SO_PIN:?set PKCS11_BENCH_SO_PIN}"
mkdir -p "$dir/tokens"
cat > "$dir/softhsm2.conf" <<EOF
directories.tokendir = $dir/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
EOF
SOFTHSM2_CONF="$dir/softhsm2.conf" softhsm2-util --init-token --free --label "${PKCS11_BENCH_TOKEN:-bench}" \
  --so-pin "$PKCS11_BENCH_SO_PIN" --pin "$PKCS11_BENCH_PIN"
