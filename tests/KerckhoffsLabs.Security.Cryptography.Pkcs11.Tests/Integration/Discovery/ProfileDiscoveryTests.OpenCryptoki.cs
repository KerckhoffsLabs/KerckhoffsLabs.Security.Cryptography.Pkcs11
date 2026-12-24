using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>Profile discovery over opencryptoki — thin wrapper over <see cref="ProfileDiscoveryTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class ProfileDiscoveryTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void Profiles_AreStandardOrVendorDefined() => ProfileDiscoveryTestCases.Assert_Profiles_AreStandardOrVendorDefined(_backend);

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void ProfileObject_IsFoundAndReadsBack() => ProfileDiscoveryTestCases.Assert_ProfileObject_IsFoundAndReadsBack(_backend);
}
