using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Session pools over FreeHSM — thin wrapper over <see cref="SessionPoolTestCases"/>.</summary>
[Collection("FreeHsm")]
public sealed class SessionPoolTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce() =>
        SessionPoolTestCases.Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void Pool_HoldsNoMoreSessionsThanTheTokenAllows() =>
        SessionPoolTestCases.Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(_backend);
}
