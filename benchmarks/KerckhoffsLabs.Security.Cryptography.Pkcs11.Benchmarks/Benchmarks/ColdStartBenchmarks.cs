using System.Diagnostics;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// Process-level cold start, System.CommandLine style: one invocation = one process start of a published
/// executable, waited to exit. Variants (benchmarks/ColdStart/publish-coldstart.sh):
/// <list type="bullet">
/// <item>empty-{jit,r2r,aot}: ColdStart.Empty, which returns at once (the runtime's own floor).</item>
/// <item>app-{jit,r2r,aot}-{noop,softhsm}: ColdStart.App — Pkcs11Library.Load → C_Initialize →
/// GetSlotByTokenLabel + OpenLoggedInSession → FindKeys(CKA_CLASS=private, label) → one ECDSA Sign → dispose → exit.</item>
/// </list>
/// jit = framework-dependent IL; r2r = PublishReadyToRun (app + library + package assemblies precompiled);
/// aot = PublishAot, self-contained. Executables are found under PKCS11_BENCH_COLDSTART_DIR.
/// </summary>
[Config(typeof(Config))]
[MemoryDiagnoser]
public class ColdStartBenchmarks
{
    private sealed class Config : ManualConfig
    {
        public Config() => AddJob(Job.Default
            .WithInvocationCount(1)
            .WithUnrollFactor(1)
            .WithWarmupCount(3)
            .WithIterationCount(40)
            .WithId("ColdStart"));
    }

    [Params("empty-jit", "empty-r2r", "empty-aot",
            "app-jit-noop", "app-r2r-noop", "app-aot-noop",
            "app-jit-softhsm", "app-r2r-softhsm", "app-aot-softhsm")]
    public string Variant { get; set; } = "";

    private ProcessStartInfo _psi = null!;

    [GlobalSetup]
    public void Setup()
    {
        string dir = Environment.GetEnvironmentVariable("PKCS11_BENCH_COLDSTART_DIR")
                     ?? throw new InvalidOperationException("PKCS11_BENCH_COLDSTART_DIR is not set");
        string[] parts = Variant.Split('-');
        bool app = parts[0] == "app";
        string exe = Path.Combine(dir, $"{parts[0]}-{parts[1]}", app ? "ColdStart.App" : "ColdStart.Empty");
        _psi = new ProcessStartInfo(exe) { UseShellExecute = false };
        if (app)
            _psi.ArgumentList.Add(BenchEnvironment.ModulePath(parts[2] == "noop" ? Backend.Noop : Backend.SoftHsm));
        if (Run() != 0) throw new InvalidOperationException($"{Variant} exited with an error");
    }

    [Benchmark]
    public int Run()
    {
        using Process p = Process.Start(_psi)!;
        p.WaitForExit();
        return p.ExitCode;
    }
}
