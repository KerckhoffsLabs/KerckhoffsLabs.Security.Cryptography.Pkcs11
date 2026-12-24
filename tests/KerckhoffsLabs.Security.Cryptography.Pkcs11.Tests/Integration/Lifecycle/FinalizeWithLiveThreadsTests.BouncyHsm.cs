using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>FinalizeWithLiveThreads over BouncyHsm — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("BouncyHsm")]
public sealed class FinalizeWithLiveThreadsTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void FinalizeWithLiveThreads_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeWithLiveThreads);
}
