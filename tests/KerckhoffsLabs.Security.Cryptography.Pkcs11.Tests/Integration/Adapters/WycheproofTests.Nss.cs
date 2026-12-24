using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>RSA-PSS, ECDSA and EdDSA verification from Wycheproof, over Nss — thin wrapper over <see cref="WycheproofRsaPssTestCases"/>, <see cref="WycheproofEcdsaTestCases"/> and <see cref="WycheproofEdDsaTestCases"/>.</summary>
[Collection("Nss")]
public sealed class WycheproofTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(WycheproofRsaPssTestCases.Groups), MemberType = typeof(WycheproofRsaPssTestCases))]
    public void RsaPss_Verification_Wycheproof(string file, string leg) => WycheproofRsaPssTestCases.Assert_RsaPss_Verification_Wycheproof(_backend, file, leg);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(WycheproofEcdsaTestCases.Groups), MemberType = typeof(WycheproofEcdsaTestCases))]
    public void Ecdsa_Verification_Wycheproof(string file, string leg) => WycheproofEcdsaTestCases.Assert_Ecdsa_Verification_Wycheproof(_backend, file, leg);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(WycheproofEdDsaTestCases.Curves), MemberType = typeof(WycheproofEdDsaTestCases))]
    public void EdDsa_Verification_Wycheproof(string curve) =>
        WycheproofEdDsaTestCases.Assert_EdDsa_Verification_Wycheproof(_backend, curve,
            notTakenBecause: curve == "Ed448" ? "NSS does not take an Ed448 key (CKR_DOMAIN_PARAMS_INVALID)." : null);
}
