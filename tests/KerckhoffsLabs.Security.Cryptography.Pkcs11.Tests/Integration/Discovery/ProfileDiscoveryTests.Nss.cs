using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>Profile discovery over NSS softoken — thin wrapper over <see cref="ProfileDiscoveryTestCases"/>.</summary>
[Collection("Nss")]
public sealed class ProfileDiscoveryTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Profiles_AreStandardOrVendorDefined() => ProfileDiscoveryTestCases.Assert_Profiles_AreStandardOrVendorDefined(_backend);
}
