#!/bin/bash
# Counts the methods the JIT compiles during one cold-start run (DOTNET_JitDisasmSummary), per variant.
# Needs PKCS11_BENCH_PIN (and SOFTHSM2_CONF for softhsm). Output files go to $2 (default /tmp).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out}"
dst="${2:-/tmp}"
noop="$here/../noop-module/libnoop_pkcs11.so"
run() {
  name="$1"; shift
  DOTNET_JitStdOutFile="$dst/jit-$name.txt" DOTNET_JitDisasmSummary=1 "$@" >/dev/null 2>&1
  total=$(grep -c "JIT compiled" "$dst/jit-$name.txt")
  lib=$(grep "JIT compiled" "$dst/jit-$name.txt" | grep -c "KerckhoffsLabs.Security.Cryptography.Pkcs11")
  echo "$name: $total methods JIT-compiled ($lib in KerckhoffsLabs.Security.Cryptography.Pkcs11)"
}
run empty-jit "$out/empty-jit/ColdStart.Empty"
run app-jit-noop "$out/app-jit/ColdStart.App" "$noop"
run empty-r2r "$out/empty-r2r/ColdStart.Empty"
run app-r2r-noop "$out/app-r2r/ColdStart.App" "$noop"
