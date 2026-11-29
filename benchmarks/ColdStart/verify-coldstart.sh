#!/bin/bash
# Runs every published cold-start variant once and prints its exit code (0 = signed successfully).
# Needs SOFTHSM2_CONF, PKCS11_BENCH_PIN; creates the persistent "coldstart" key on first use.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out}"
noop="$here/../noop-module/libnoop_pkcs11.so"
softhsm="${PKCS11_BENCH_SOFTHSM_MODULE:-/usr/local/lib/softhsm/libsofthsm2.so}"
ls -l "$out"/app-jit/*.dll "$out"/app-r2r/*.dll
"$out/app-jit/ColdStart.App" "$softhsm" --setup; echo "setup=$?"
for v in jit r2r aot; do
  "$out/app-$v/ColdStart.App" "$softhsm"; echo "$v softhsm=$?"
  "$out/app-$v/ColdStart.App" "$noop"; echo "$v noop=$?"
  "$out/empty-$v/ColdStart.Empty"; echo "$v empty=$?"
done
