using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Session pools over Kryoptic — thin wrapper over <see cref="SessionPoolTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class SessionPoolTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce() =>
        SessionPoolTestCases.Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void Pool_HoldsNoMoreSessionsThanTheTokenAllows() =>
        SessionPoolTestCases.Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(_backend);
}
