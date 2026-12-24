using System.Globalization;
using System.Numerics;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>RSA-PSS, ECDSA and EdDSA verification from Wycheproof, over WolfPkcs11 — thin wrapper over <see cref="WycheproofRsaPssTestCases"/>, <see cref="WycheproofEcdsaTestCases"/> and <see cref="WycheproofEdDsaTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class WycheproofTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(WycheproofRsaPssTestCases.Groups), MemberType = typeof(WycheproofRsaPssTestCases))]
    // wolfPKCS11 answers CKR_FUNCTION_FAILED, not CKR_SIGNATURE_INVALID or CKR_SIGNATURE_LEN_RANGE, for a signature
    // wolfCrypt refuses before the PSS check: one of the wrong length, or of the value 0, 1, n - 1 or more. Each is still
    // a refusal; only the return code is wrong.
    public void RsaPss_Verification_Wycheproof(string file, string leg) =>
        WycheproofRsaPssTestCases.Assert_RsaPss_Verification_Wycheproof(_backend, file, leg, v =>
            OutOfRsaRange(v.Modulus, v.Signature) ? "wolfPKCS11 answers C_Verify on an RSA signature out of range with CKR_FUNCTION_FAILED." : null);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(WycheproofEcdsaTestCases.Groups), MemberType = typeof(WycheproofEcdsaTestCases))]
    // wolfPKCS11 answers CKR_FUNCTION_FAILED, not CKR_SIGNATURE_INVALID, for an r or s outside [1, n - 1]. Each is
    // still a refusal; only the return code is wrong.
    public void Ecdsa_Verification_Wycheproof(string file, string leg) =>
        WycheproofEcdsaTestCases.Assert_Ecdsa_Verification_Wycheproof(_backend, file, leg, v =>
            OutOfEcdsaRange(v.Curve, v.Signature) ? "wolfPKCS11 answers C_Verify on an r or s outside [1, n - 1] with CKR_FUNCTION_FAILED." : null);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(WycheproofEdDsaTestCases.Curves), MemberType = typeof(WycheproofEdDsaTestCases))]
    public void EdDsa_Verification_Wycheproof(string curve) => WycheproofEdDsaTestCases.Assert_EdDsa_Verification_Wycheproof(_backend, curve);

    private static bool OutOfRsaRange(byte[] modulus, byte[] signature)
    {
        var n = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature, isUnsigned: true, isBigEndian: true);
        return signature.Length != (int)((n.GetBitLength() + 7) / 8) || s <= 1 || s >= n - 1;
    }

    // The orders of P-384 and P-521 (FIPS 186-5 / SP 800-186 §3.2.1).
    private static readonly BigInteger P384Order = BigInteger.Parse(
        "00ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    private static readonly BigInteger P521Order = BigInteger.Parse(
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static bool OutOfEcdsaRange(string curve, byte[] signature)
    {
        BigInteger n = curve == "secp521r1" ? P521Order : P384Order;
        if (signature.Length != 2 * (int)((n.GetBitLength() + 7) / 8))
            return false;
        int half = signature.Length / 2;
        var r = new BigInteger(signature.AsSpan(0, half), isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature.AsSpan(half), isUnsigned: true, isBigEndian: true);
        return r.IsZero || s.IsZero || r >= n || s >= n;
    }
}
