using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>FinalizeWithLiveThreads over Kryoptic — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("Kryoptic")]
public sealed class FinalizeWithLiveThreadsTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void FinalizeWithLiveThreads_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeWithLiveThreads);
}
