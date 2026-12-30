using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>FinalizeWithLiveThreads over FreeHSM — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("FreeHsm")]
public sealed class FinalizeWithLiveThreadsTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void FinalizeWithLiveThreads_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeWithLiveThreads);

    // The control: workers that exit before C_Finalize do not crash the process.
    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void FinalizeAfterTheThreadsExit_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeAfterTheThreadsExit);

    // FreeHSM stays mapped after its last unload from 2.12.0 (-z nodelete), so a worker that used it ends safely after
    // the library is disposed. Before, the module's destructor freed its OSSL_LIB_CTX and OpenSSL's thread-exit handler
    // read it as the worker ended: the process died, though not on every machine, so the probe also asks that the module
    // be still mapped. PKCS#11 says nothing of unloading, so this is FreeHSM's alone.
    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void UnloadWithLiveThreads_Survives()
    {
        ProbeOutcome outcome = LifecycleProbe.Run(_backend, ProbeScenario.UnloadWithLiveThreads, moduleParameters: null);
        LifecycleProbe.Assert_Completes(outcome);
        Assert.Contains(LifecycleProbe.MappedAfterUnload, outcome.Report);
    }
}
