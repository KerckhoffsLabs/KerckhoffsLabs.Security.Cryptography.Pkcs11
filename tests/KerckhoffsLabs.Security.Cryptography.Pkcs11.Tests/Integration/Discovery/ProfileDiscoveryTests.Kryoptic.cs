using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>Profile discovery over Kryoptic — thin wrapper over <see cref="ProfileDiscoveryTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class ProfileDiscoveryTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    // Built with kryoptic-lib's "profiles" feature (build/build-kryoptic.sh). No Complete Provider: Kryoptic
    // leaves it out, as it does not implement every mechanism.
    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void Profiles_AreStandardOrVendorDefined() => ProfileDiscoveryTestCases.Assert_Profiles_AreStandardOrVendorDefined(_backend,
        [CkpProfile.CKP_BASELINE_PROVIDER, CkpProfile.CKP_EXTENDED_PROVIDER, CkpProfile.CKP_AUTHENTICATION_TOKEN,
         CkpProfile.CKP_PUBLIC_CERTIFICATES_TOKEN, CkpProfile.CKP_HKDF_TLS_TOKEN]);
}
