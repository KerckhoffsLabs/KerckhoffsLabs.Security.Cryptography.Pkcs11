using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;
using static KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors.WycheproofVectors;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>
/// ECDSA verification against the Wycheproof <c>ecdsa_secp384r1_sha512_p1363_test.json</c> and
/// <c>ecdsa_secp521r1_sha512_p1363_test.json</c> vectors (see <see cref="WycheproofVectors"/>). SHA-512 is longer
/// than the P-384 order, so the verifier must keep its leftmost 384 bits (FIPS 186-5 §6.4.2), and shorter than the
/// P-521 order, so it must not pad it on the wrong side: the classic places for a verifier to go wrong, which the
/// vectors aim at with hashes of special forms, r and s at the edges of their range, values that need a modular
/// inverse or a point doubling, and public keys at the edges of the curve. Wycheproof has no P-521 / SHA-256 file.
/// </summary>
/// <remarks>
/// Each vector runs through two legs, each gated on its own mechanism: the raw <c>CKM_ECDSA</c> over the SHA-512
/// digest computed here, where the token does the truncation, and the combined <c>CKM_ECDSA_SHA512</c>. The
/// signature is r‖s, the form PKCS#11 takes. A refused vector is <c>CKR_SIGNATURE_INVALID</c> or
/// <c>CKR_SIGNATURE_LEN_RANGE</c>; any other code is a wrong answer. A shorter r‖s of a valid signature, which
/// Wycheproof's P1363 files mark invalid, is acceptable here: PKCS#11 lets a verifier take it (see
/// <see cref="Pkcs11Result"/>).
/// </remarks>
internal static class WycheproofEcdsaTestCases
{
    public static TheoryData<string, string> Groups =>
        [.. EcdsaVerifications.Select(v => v.File).Distinct().SelectMany(f => new[] { (f, "raw"), (f, "combined") })];

    // declared gives the reason a backend gets a vector wrong, or null when it gets it right; notTakenBecause declares
    // that the backend refuses the whole run as something it does not take (see WycheproofVerdicts).
    internal static void Assert_Ecdsa_Verification_Wycheproof(
        IPkcs11Backend backend, string file, string leg, Func<EcdsaVerification, string?>? declared = null, string? notTakenBecause = null)
    {
        List<EcdsaVerification> vectors = [.. EcdsaVerifications.Where(v => v.File == file)];
        Assert.NotEmpty(vectors);
        backend.RequireMechanism(leg == "raw" ? CKM.CKM_ECDSA : Combined(vectors[0].Sha));

        var verdicts = new WycheproofVerdicts($"{file} ({leg})");
        Run(backend, vectors, leg, (v, outcome) => verdicts.Record(v.TcId, v.Comment, Pkcs11Result(v), outcome, declared?.Invoke(v)));
        verdicts.AssertAllRight(notTakenBecause);
    }

    // PKCS#11 v3.2 ("EC Signatures") lets a verifier take an r‖s shorter than 2·nLen bytes, of even length, its halves
    // r and s; P1363 does not, so Wycheproof marks such a signature invalid. Under PKCS#11 either verdict is right.
    internal static string Pkcs11Result(EcdsaVerification v) =>
        v.Flags.Contains("SignatureSize") && v.Signature.Length % 2 == 0 && v.Signature.Length > 0 && v.Signature.Length < 2 * NLen(v.Curve)
            ? "acceptable"
            : v.Result;

    internal static int NLen(string curve) => curve switch
    {
        "secp384r1" => 48,
        "secp521r1" => 66,
        _ => throw new ArgumentOutOfRangeException(nameof(curve), curve, null),
    };

    // Runs each vector in one session, importing each group's public key once, and reports its outcome.
    internal static void Run(IPkcs11Backend backend, IEnumerable<EcdsaVerification> vectors, string leg, Action<EcdsaVerification, string> outcome) =>
        AcvpKnownAnswerTestCases.WithSession(backend, session =>
        {
            foreach (var group in vectors.GroupBy(v => Convert.ToHexString(v.PublicPoint)))
            {
                EcdsaVerification first = group.First();
                ObjectHandle pub;
                try
                {
                    pub = ImportPublicKey(session, first.Curve, first.PublicPoint);
                }
                catch (Pkcs11Exception ex)
                {
                    foreach (EcdsaVerification v in group)
                        outcome(v, $"importing the public key answered {ex.ReturnValue}");
                    continue;
                }
                try
                {
                    foreach (EcdsaVerification v in group)
                        outcome(v, Verify(session, pub, v, leg));
                }
                finally { session.DestroyObject(pub); }
            }
        });

    private static string Verify(Pkcs11SessionCore session, ObjectHandle pub, EcdsaVerification v, string leg)
    {
        (Mechanism mechanism, byte[] data) = leg == "raw"
            ? (new Mechanism(CKM.CKM_ECDSA), Digest(v.Sha, v.Message))
            : (new Mechanism(Combined(v.Sha)), v.Message);
        try
        {
            return session.Verify(mechanism, pub, data, v.Signature) ? WycheproofVerdicts.Verified : WycheproofVerdicts.Refused;
        }
        catch (Pkcs11Exception ex)
        {
            return $"C_Verify answered {ex.ReturnValue}";
        }
    }

    // CKA_EC_PARAMS is the named curve's OID; CKA_EC_POINT the uncompressed point in a DER OCTET STRING.
    private static ObjectHandle ImportPublicKey(Pkcs11SessionCore session, string curve, byte[] point)
    {
        byte[] oid = curve switch
        {
            "secp384r1" => [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22],
            "secp521r1" => [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23],
            _ => throw new ArgumentOutOfRangeException(nameof(curve), curve, null),
        };
        byte[] ecPoint = point.Length < 0x80 ? [0x04, (byte)point.Length, .. point] : [0x04, 0x81, (byte)point.Length, .. point];
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var parameters = new ObjectAttribute(CKA.CKA_EC_PARAMS, oid);
        using var ec = new ObjectAttribute(CKA.CKA_EC_POINT, ecPoint);
        return session.CreateObject([cls, type, token, verify, parameters, ec]);
    }

    // Unknown hash names fail loudly, so a vector file added later cannot run under the wrong hash.
    private static CKM Combined(string sha) => sha switch
    {
        "SHA-512" => CKM.CKM_ECDSA_SHA512,
        _ => throw new ArgumentOutOfRangeException(nameof(sha), sha, null),
    };

    private static byte[] Digest(string sha, byte[] message) => sha switch
    {
        "SHA-512" => SHA512.HashData(message),
        _ => throw new ArgumentOutOfRangeException(nameof(sha), sha, null),
    };
}
