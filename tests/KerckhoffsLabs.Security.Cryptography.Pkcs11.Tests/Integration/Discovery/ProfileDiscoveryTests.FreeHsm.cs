using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>Profile discovery over FreeHSM — thin wrapper over <see cref="ProfileDiscoveryTestCases"/>.</summary>
[Collection("FreeHsm")]
public sealed class ProfileDiscoveryTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void Profiles_AreStandardOrVendorDefined() => ProfileDiscoveryTestCases.Assert_Profiles_AreStandardOrVendorDefined(_backend);
}
