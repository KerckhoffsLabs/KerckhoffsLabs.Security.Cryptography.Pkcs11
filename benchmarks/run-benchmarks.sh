#!/bin/bash
# Runs the benchmark suite in Release with the environment the benchmarks read.
#   PKCS11_BENCH_SOFTHSM_DIR     directory holding softhsm2.conf + the throwaway "bench" token
#                                (created by benchmarks/setup-softhsm.sh); needed for SoftHsm_* only
#   PKCS11_BENCH_SOFTHSM_MODULE  path to libsofthsm2.so; needed for SoftHsm_* only
#   PKCS11_BENCH_PIN             user PIN of that throwaway token (never a real token's PIN). The no-op
#                                module accepts any PIN, so a run without SoftHSM may leave it unset.
#   PKCS11_BENCH_NOOP_LATENCY_US, PKCS11_BENCH_NOOP_SERIALIZE   the no-op module's slow-module mode (CP-034)
# Everything after the script name is passed to BenchmarkDotNet (or "--smoke [filter]", "--calls [filter]").
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${PKCS11_BENCH_SOFTHSM_DIR:-}" ]; then
  export SOFTHSM2_CONF="$PKCS11_BENCH_SOFTHSM_DIR/softhsm2.conf"
  : "${PKCS11_BENCH_PIN:?set PKCS11_BENCH_PIN to the throwaway token PIN}"
fi
export PKCS11_BENCH_PIN="${PKCS11_BENCH_PIN:-noop-any-pin}"
export PKCS11_BENCH_NOOP_MODULE="$here/noop-module/libnoop_pkcs11.so"
export PKCS11_BENCH_TOKEN="${PKCS11_BENCH_TOKEN:-bench}"
export PKCS11_BENCH_COLDSTART_DIR="${PKCS11_BENCH_COLDSTART_DIR:-$here/ColdStart/out}"
[ -f "$PKCS11_BENCH_NOOP_MODULE" ] || "$here/noop-module/build.sh"
proj="$here/KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks"
# No lingering MSBuild node, from this build or from the project BenchmarkDotNet builds for each job: it would
# keep running beside the measurement.
export MSBUILDDISABLENODEREUSE=1
dotnet build -c Release "$proj" -v q -nologo -nodeReuse:false >/dev/null
cd "$proj"
exec dotnet "bin/Release/net10.0/KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.dll" "$@"
