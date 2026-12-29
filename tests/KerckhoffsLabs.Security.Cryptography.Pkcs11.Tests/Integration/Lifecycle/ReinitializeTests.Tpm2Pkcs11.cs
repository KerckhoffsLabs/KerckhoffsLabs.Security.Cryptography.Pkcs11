using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Reinitialize over tpm2-pkcs11 — run in a child process by <see cref="LifecycleProbe"/>.</summary>
[Collection("Tpm2Pkcs11")]
public sealed class ReinitializeTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void FinalizeThenInitialize_WorksAgain() => LifecycleProbe.Assert_Completes(_backend, ProbeScenario.Reinitialize);
}
