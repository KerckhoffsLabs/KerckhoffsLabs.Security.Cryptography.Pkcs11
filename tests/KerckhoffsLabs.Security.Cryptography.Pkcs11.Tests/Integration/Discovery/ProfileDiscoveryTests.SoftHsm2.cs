using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>Profile discovery over SoftHSM2 — thin wrapper over <see cref="ProfileDiscoveryTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class ProfileDiscoveryTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Profiles_AreStandardOrVendorDefined() => ProfileDiscoveryTestCases.Assert_Profiles_AreStandardOrVendorDefined(_backend);
}
