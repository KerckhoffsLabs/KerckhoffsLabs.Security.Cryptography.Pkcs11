using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Reinitialize over wolfPKCS11 — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class ReinitializeTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void FinalizeThenInitialize_WorksAgain() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.Reinitialize);
}
