using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Reinitialize over opencryptoki — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class ReinitializeTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void FinalizeThenInitialize_WorksAgain() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.Reinitialize);
}
