using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Session pools over SoftHSM2 — thin wrapper over <see cref="SessionPoolTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class SessionPoolTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce() =>
        SessionPoolTestCases.Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Pool_HoldsNoMoreSessionsThanTheTokenAllows() =>
        SessionPoolTestCases.Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(_backend);
}
