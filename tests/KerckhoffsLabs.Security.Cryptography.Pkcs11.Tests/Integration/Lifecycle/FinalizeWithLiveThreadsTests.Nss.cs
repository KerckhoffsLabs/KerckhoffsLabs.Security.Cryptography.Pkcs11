using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>FinalizeWithLiveThreads over NSS softoken — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("Nss")]
public sealed class FinalizeWithLiveThreadsTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void FinalizeWithLiveThreads_Survives() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.FinalizeWithLiveThreads, Settings.NssModuleParameters);
}
