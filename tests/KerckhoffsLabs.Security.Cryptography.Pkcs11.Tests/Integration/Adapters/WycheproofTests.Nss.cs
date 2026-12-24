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
    // NSS 3.51 answers an r‖s longer than 2·nLen with CKR_DATA_LEN_RANGE, not CKR_SIGNATURE_LEN_RANGE; the NSS the
    // other legs run gives the spec code. Which release changed it is not known, so the declaration stops at 3.52.
    public void Ecdsa_Verification_Wycheproof(string file, string leg) =>
        WycheproofEcdsaTestCases.Assert_Ecdsa_Verification_Wycheproof(_backend, file, leg, v =>
            _backend.SoftokenVersion < new Version(3, 52) && v.Signature.Length > 2 * WycheproofEcdsaTestCases.NLen(v.Curve)
                ? "NSS 3.51 answers C_Verify with an r‖s longer than 2·nLen with CKR_DATA_LEN_RANGE."
                : null);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(WycheproofEdDsaTestCases.Curves), MemberType = typeof(WycheproofEdDsaTestCases))]
    public void EdDsa_Verification_Wycheproof(string curve) =>
        WycheproofEdDsaTestCases.Assert_EdDsa_Verification_Wycheproof(_backend, curve,
            notTakenBecause: curve == "Ed448" ? "NSS does not take an Ed448 key (CKR_DOMAIN_PARAMS_INVALID)." : null);
}
