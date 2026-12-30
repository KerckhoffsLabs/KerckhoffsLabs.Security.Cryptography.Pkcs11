using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Session pools over NSS softoken — thin wrapper over <see cref="SessionPoolTestCases"/>.</summary>
[Collection("Nss")]
public sealed class SessionPoolTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce() =>
        SessionPoolTestCases.Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Pool_HoldsNoMoreSessionsThanTheTokenAllows() =>
        SessionPoolTestCases.Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(_backend);
}
