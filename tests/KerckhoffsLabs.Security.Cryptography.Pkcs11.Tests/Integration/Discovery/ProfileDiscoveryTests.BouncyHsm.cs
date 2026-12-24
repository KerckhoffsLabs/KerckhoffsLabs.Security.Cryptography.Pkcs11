using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>Profile discovery over BouncyHsm — thin wrapper over <see cref="ProfileDiscoveryTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class ProfileDiscoveryTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void Profiles_AreStandardOrVendorDefined() => ProfileDiscoveryTestCases.Assert_Profiles_AreStandardOrVendorDefined(_backend);
}
