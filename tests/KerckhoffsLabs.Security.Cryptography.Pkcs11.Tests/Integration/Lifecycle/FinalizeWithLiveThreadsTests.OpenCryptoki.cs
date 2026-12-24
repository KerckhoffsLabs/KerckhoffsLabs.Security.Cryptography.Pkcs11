using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>FinalizeWithLiveThreads over opencryptoki — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class FinalizeWithLiveThreadsTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.FinalizeWithLiveThreadsAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "opencryptoki's C_Finalize frees the OpenSSL context other threads still hold (BL-189)")]
    public void FinalizeWithLiveThreads_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeWithLiveThreads);

    // The control: workers that exit before C_Finalize do not crash the process.
    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void FinalizeAfterTheThreadsExit_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeAfterTheThreadsExit);
}
