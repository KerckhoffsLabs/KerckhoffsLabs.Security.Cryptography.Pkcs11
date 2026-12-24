using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>FinalizeWithLiveThreads over SoftHSM2 — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("SoftHsm")]
public sealed class FinalizeWithLiveThreadsTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void FinalizeWithLiveThreads_Survives()
    {
        // The gate fixture points the process-wide SOFTHSM2_CONF at its own token store, so name this fixture's.
        LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeWithLiveThreads, environment: _backend.ChildEnvironment);
    }
}
