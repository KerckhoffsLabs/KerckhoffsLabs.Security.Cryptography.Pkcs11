using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>RSA-PSS, ECDSA and EdDSA verification from Wycheproof, over BouncyHsm — thin wrapper over <see cref="WycheproofRsaPssTestCases"/>, <see cref="WycheproofEcdsaTestCases"/> and <see cref="WycheproofEdDsaTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class WycheproofTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(WycheproofRsaPssTestCases.Groups), MemberType = typeof(WycheproofRsaPssTestCases))]
    // BouncyHsm's client refuses an empty signature with CKR_ARGUMENTS_BAD (BouncyHsmBackendFixture.BouncyHsmAcceptsEmptySignature).
    public void RsaPss_Verification_Wycheproof(string file, string leg) =>
        WycheproofRsaPssTestCases.Assert_RsaPss_Verification_Wycheproof(_backend, file, leg, v => EmptySignature(v.Signature));

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(WycheproofEcdsaTestCases.Groups), MemberType = typeof(WycheproofEcdsaTestCases))]
    public void Ecdsa_Verification_Wycheproof(string file, string leg) => WycheproofEcdsaTestCases.Assert_Ecdsa_Verification_Wycheproof(_backend, file, leg);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(WycheproofEdDsaTestCases.Curves), MemberType = typeof(WycheproofEdDsaTestCases))]
    // Besides the empty signature, BouncyHsm answers C_Verify under a small-order Ed25519 public key with
    // CKR_GENERAL_ERROR, which Wycheproof leaves to the verifier to take or refuse (CKR_SIGNATURE_INVALID).
    public void EdDsa_Verification_Wycheproof(string curve) =>
        WycheproofEdDsaTestCases.Assert_EdDsa_Verification_Wycheproof(_backend, curve, v =>
            EmptySignature(v.Signature)
            ?? (v.Flags.Contains("SmallOrderPublicKey") ? "BouncyHsm answers C_Verify under a small-order Ed25519 key with CKR_GENERAL_ERROR." : null));

    private static string? EmptySignature(byte[] signature) =>
        signature.Length == 0 && !BouncyHsmBackendFixture.BouncyHsmAcceptsEmptySignature
            ? "BouncyHsm refuses an empty signature with CKR_ARGUMENTS_BAD (BouncyHsmBackendFixture.BouncyHsmAcceptsEmptySignature)."
            : null;
}
