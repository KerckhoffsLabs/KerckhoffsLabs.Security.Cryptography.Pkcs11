using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>RSA-PSS, ECDSA and EdDSA verification from Wycheproof, over CratonHsm — thin wrapper over <see cref="WycheproofRsaPssTestCases"/>, <see cref="WycheproofEcdsaTestCases"/> and <see cref="WycheproofEdDsaTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class WycheproofTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(WycheproofRsaPssTestCases.Groups), MemberType = typeof(WycheproofRsaPssTestCases))]
    // Craton HSM lists raw CKM_RSA_PKCS_PSS but refuses it with CKR_MECHANISM_PARAM_INVALID whatever the parameters, as
    // in RSAPkcs11Tests_CratonHsm. Through the combined mechanism it verifies with the hash's salt length, whatever sLen
    // asks.
    public void RsaPss_Verification_Wycheproof(string file, string leg) =>
        WycheproofRsaPssTestCases.Assert_RsaPss_Verification_Wycheproof(_backend, file, leg,
            declared: v => CratonHsmBackendFixture.PssSaltLengthIgnoredOn(v)
                ? "Craton HSM verifies PSS with the hash's salt length (CratonHsmBackendFixture.CratonHsmVerifiesThePssSaltLengthAsked)."
                : null,
            notTakenBecause: leg == "raw" ? "Craton HSM refuses raw CKM_RSA_PKCS_PSS with CKR_MECHANISM_PARAM_INVALID whatever the parameters." : null);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(WycheproofEcdsaTestCases.Groups), MemberType = typeof(WycheproofEcdsaTestCases))]
    public void Ecdsa_Verification_Wycheproof(string file, string leg) => WycheproofEcdsaTestCases.Assert_Ecdsa_Verification_Wycheproof(_backend, file, leg);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(WycheproofEdDsaTestCases.Curves), MemberType = typeof(WycheproofEdDsaTestCases))]
    public void EdDsa_Verification_Wycheproof(string curve) =>
        WycheproofEdDsaTestCases.Assert_EdDsa_Verification_Wycheproof(_backend, curve,
            notTakenBecause: curve == "Ed448" ? "Craton HSM does not take an Ed448 public key (CKR_CURVE_NOT_SUPPORTED)." : null);
}
