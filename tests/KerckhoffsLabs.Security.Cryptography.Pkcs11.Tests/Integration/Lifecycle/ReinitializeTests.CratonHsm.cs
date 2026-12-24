using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Reinitialize over Craton HSM — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("CratonHsm")]
public sealed class ReinitializeTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Fact(Skip = "Craton HSM keeps its tokens in memory (persist_objects = false), so another instance of the module has no fixture token")]
    public void FinalizeThenInitialize_WorksAgain() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.Reinitialize);
}
