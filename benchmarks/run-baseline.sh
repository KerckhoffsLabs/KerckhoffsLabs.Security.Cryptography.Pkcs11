#!/bin/bash
# The baseline measurement queue, one BenchmarkDotNet run per group so a failure loses one group only.
# Noop/AOT groups: Default job capped at 30 iterations (the 2-core laptop otherwise hits the
# 100-iteration ceiling on every case, ~2 min each). SoftHsm classes carry their own job attributes.
# Log: $PKCS11_BENCH_LOG (default /tmp/pkcs11-bench.log). Results: the benchmark project's
# BenchmarkDotNet.Artifacts/results (JIT) and BenchmarkDotNet.Artifacts.aot/results (Native AOT job).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
log="${PKCS11_BENCH_LOG:-/tmp/pkcs11-bench.log}"
run() { echo "=== $(date -Is) $*" >> "$log"; "$here/run-benchmarks.sh" "$@" >> "$log" 2>&1; echo "=== $(date -Is) exit $?" >> "$log"; }

groups=("${@}")
[ ${#groups[@]} -eq 0 ] && groups=(noop softhsm coldstart aot)
for g in "${groups[@]}"; do
  case "$g" in
    noop)      run --filter '*Noop_SignVerify*' '*Noop_Digest*' '*Noop_AesGcm*' '*Noop_Random*' '*Noop_Attributes*' \
                            '*Noop_Find*' '*Noop_ObjectLifecycle*' '*Noop_KeyPair*' '*Noop_Session*' '*Noop_Concurrency*' --maxIterationCount 30 ;;
    softhsm)   run --filter '*SoftHsm_*' ;;
    coldstart) run --filter '*ColdStartBenchmarks*' ;;
    aot)       run --filter '*Noop_SignVerify*' '*Noop_Digest*' --runtimes net10.0 nativeaot10.0 --maxIterationCount 30 \
                   --artifacts "$here/KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks/BenchmarkDotNet.Artifacts.aot" ;;
  esac
done
echo "=== $(date -Is) QUEUE DONE" >> "$log"
