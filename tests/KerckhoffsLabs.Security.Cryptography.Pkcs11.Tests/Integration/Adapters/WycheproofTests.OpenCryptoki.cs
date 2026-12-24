using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>RSA-PSS, ECDSA and EdDSA verification from Wycheproof, over OpenCryptoki — thin wrapper over <see cref="WycheproofRsaPssTestCases"/>, <see cref="WycheproofEcdsaTestCases"/> and <see cref="WycheproofEdDsaTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class WycheproofTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(WycheproofRsaPssTestCases.Groups), MemberType = typeof(WycheproofRsaPssTestCases))]
    public void RsaPss_Verification_Wycheproof(string file, string leg) => WycheproofRsaPssTestCases.Assert_RsaPss_Verification_Wycheproof(_backend, file, leg);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(WycheproofEcdsaTestCases.Groups), MemberType = typeof(WycheproofEcdsaTestCases))]
    // opencryptoki answers CKR_FUNCTION_FAILED for a signature whose verification reaches the point at infinity, as on
    // P-256 (OpenCryptokiBackendFixture.OpenCryptokiRefusesAPointAtInfinitySignatureAsInvalid). It is still a refusal.
    public void Ecdsa_Verification_Wycheproof(string file, string leg) =>
        WycheproofEcdsaTestCases.Assert_Ecdsa_Verification_Wycheproof(_backend, file, leg, v =>
            !OpenCryptokiBackendFixture.OpenCryptokiRefusesAPointAtInfinitySignatureAsInvalid && PointAtInfinity.Contains((v.File, v.TcId))
                ? "opencryptoki answers C_Verify reaching the point at infinity with CKR_FUNCTION_FAILED."
                : null);

    // "point at infinity during verify", "duplication bug", "comparison with point at infinity" and two of the four
    // "public key shares x-coordinate with generator" cases.
    private static readonly (string File, int TcId)[] PointAtInfinity =
    [
        ("ecdsa_secp384r1_sha512_p1363_test", 235), ("ecdsa_secp384r1_sha512_p1363_test", 267), ("ecdsa_secp384r1_sha512_p1363_test", 270),
        ("ecdsa_secp384r1_sha512_p1363_test", 284), ("ecdsa_secp384r1_sha512_p1363_test", 285),
        ("ecdsa_secp521r1_sha512_p1363_test", 234), ("ecdsa_secp521r1_sha512_p1363_test", 270), ("ecdsa_secp521r1_sha512_p1363_test", 273),
        ("ecdsa_secp521r1_sha512_p1363_test", 287), ("ecdsa_secp521r1_sha512_p1363_test", 288),
    ];

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(WycheproofEdDsaTestCases.Curves), MemberType = typeof(WycheproofEdDsaTestCases))]
    public void EdDsa_Verification_Wycheproof(string curve) => WycheproofEdDsaTestCases.Assert_EdDsa_Verification_Wycheproof(_backend, curve);
}
