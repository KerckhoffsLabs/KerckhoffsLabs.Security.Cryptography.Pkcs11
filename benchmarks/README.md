# Benchmarks

The library's measurement harness. It ships nothing, and it is not part of the
solution: build and run it with the scripts here.

| Path | What it is |
|---|---|
| `KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks/` | BenchmarkDotNet classes. Each comes as a `Noop_*` class (the no-op module: the wrapper's own cost) and a `SoftHsm_*` class (SoftHSMv2 on a throwaway token). Every wrapper row has a `Raw_*` baseline that calls the module directly. |
| `noop-module/` | A PKCS#11 v2.40 module, in C, whose functions return at once. It honours the calling conventions the wrapper relies on (lengths, `CKR_BUFFER_TOO_SMALL`, searches) and nothing else. |
| `ColdStart/` | Process-level cold start: a probe that loads, logs in, finds a key and signs once, published as JIT, ReadyToRun and Native AOT, next to an empty app. |
| `ApiMetrics/` | Public-API size of a compiled assembly, read with `MetadataLoadContext`. |

## Running

```sh
# The no-op classes need nothing else: the no-op module is built on first use.
benchmarks/run-benchmarks.sh --filter '*Noop_SignVerify*'

# Every no-op benchmark once, to check the setups (what CI runs), or with the native calls each makes.
benchmarks/run-benchmarks.sh --smoke Noop_
benchmarks/run-benchmarks.sh --calls Noop_AesGcm
```

The `SoftHsm_*` classes need a throwaway token. `setup-softhsm.sh` creates one under a directory of its own and never
touches your SoftHSM configuration. Use made-up PINs for it, never a real token's:

```sh
export PKCS11_BENCH_PIN=<throwaway user PIN> PKCS11_BENCH_SO_PIN=<throwaway SO PIN>
benchmarks/setup-softhsm.sh ~/pkcs11-bench
export PKCS11_BENCH_SOFTHSM_DIR=~/pkcs11-bench PKCS11_BENCH_SOFTHSM_MODULE=/path/to/libsofthsm2.so
benchmarks/run-benchmarks.sh --filter '*SoftHsm_AesGcm*'
```

`run-baseline.sh` runs the whole suite group by group; `ColdStart/publish-coldstart.sh` publishes the cold-start
variants that `ColdStartBenchmarks` starts. Results go to the project's `BenchmarkDotNet.Artifacts*` folders, which
are not committed. Run in Release, never under a debugger, on an otherwise idle machine.

## What the rows measure

- **The default policy.** The library runs under `CryptoPolicy.Recommended`, which reads a key's type and size before
  every keyed operation: +1 `C_GetAttributeValue` for an AES or HMAC key, +2 for an EC or RSA key. The no-op module
  answers an EC key's `CKA_EC_PARAMS` with the P-256 OID, so those rows are judged as real keys would be. The
  `*NoKeyInspection` classes run the same rows without that read, to isolate it.
- **Concurrency** (`ConcurrencyBenchmarks`). N threads, each with its own session and keys, 8,192 operations
  each per invocation; Mean is one thread's time per operation, so throughput is Threads / Mean. Report Random32 apart
  from the keyed rows, which carry the policy's key read. 16 threads is oversubscribed on most machines.
  `Noop_ConcurrencySerialized` loads the module with `UseOsLocking = false`, so the library serializes every call.
- **Slow-module mode.** `PKCS11_BENCH_NOOP_LATENCY_US=n` makes every no-op call wait n µs, the CPU free as while a
  device works, and `PKCS11_BENCH_NOOP_SERIALIZE=1` makes those waits one at a time, as a module with a single channel
  to its device. Together they model an HSM's latency and concurrency; keep n small (10 to 50) for a MediumRun.

## Size budgets

CI tracks the library's size and start-up cost on every change, in each run's job summary:

| Metric | Where | Gated |
|---|---|---|
| `library-il-bytes`: the library DLL, Release | Benchmarks smoke job | yes |
| `coldstart-jit-methods`: methods JIT-compiled by one cold start against the no-op module (`ColdStart.App --phases`, per phase) | Benchmarks smoke job | yes |
| `aot-smoke-linux-x64-bytes`: `tests/AotSmoke` published with Native AOT, linux-x64, module loaded dynamically; its `.mstat` symbol map is uploaded | AOT smoke job | yes |
| Public-API counts (`ApiMetrics`), JIT milliseconds | Benchmarks smoke job | no: runner noise, and the PublicAPI analyzer owns surface growth |

A gated metric fails when it grows more than 2% over its budget in `budgets.json`. The budgets are CI's numbers
(ubuntu-latest, the pinned SDK): a local build differs, so a change that moves one updates it from the value its CI
summary reports, and says why. A metric that falls more than 2% under its budget passes with a note to lower it.
`check-budgets.sh <metric> <value>` is the check.

## In CI

`.github/workflows/benchmarks.yml` (CP-037) has two jobs, both with read-only permissions and no secrets:

- **Allocation gate**, on a pull request labelled `perf`, or by hand with a `base` ref. The no-op classes, except
  the concurrency ones, run with the Dry job on the head and on the base, with `--calls` on each. `compare-runs.py`
  fails on any increase in a row's allocated bytes, exceptions or native calls per operation. Those are
  deterministic; time is never gated.
- **Trend run**, weekly and by hand. The no-op and SoftHSM classes run with the ShortRun job on a throwaway token
  with a random PIN, and the reports are kept as an artifact for 90 days. Time and concurrency are trend only.

## Notes

- The raw baselines (`Infrastructure/RawCryptoki.cs`) call the module through unsafe function pointers on purpose:
  they are what a C caller would pay. The library keeps unsafe code in `Native/`; this harness is not the library.
- The projects have their own `Directory.Build.props`, so the library's analyzer and documentation rules do not apply
  to them, and their own lock files. The cold-start probes have none, as `tests/AotSmoke`: they are published with
  Native AOT, whose compiler package depends on the machine doing the restore.
