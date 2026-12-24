using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;
using static KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors.WycheproofVectors;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>
/// RSASSA-PSS verification against the Wycheproof <c>rsa_pss_2048_sha256_mgf1_{0,32}_test.json</c> and
/// <c>rsa_pss_4096_sha512_mgf1_64_test.json</c> vectors (see <see cref="WycheproofVectors"/>): valid signatures,
/// among them messages whose hash starts or ends in zero bytes, and signatures a verifier must refuse, with a
/// modified hash, salt length, padding, trailer or masked DB, the value 0, 1, n − 1 or n, one byte too long or short,
/// and a PKCS#1 v1.5 signature in place of a PSS one.
/// </summary>
/// <remarks>
/// Each vector runs through two legs, each gated on its own mechanism, so a broken one cannot hide behind the other:
/// the combined <c>CKM_SHA256_RSA_PKCS_PSS</c> / <c>CKM_SHA512_RSA_PKCS_PSS</c>, which hashes the message on the
/// token, and the raw <c>CKM_RSA_PKCS_PSS</c> over the digest computed here, the mechanism
/// <c>RSAPkcs11.VerifyHash</c> sends for PSS. Both
/// carry the group's hash, MGF1 hash and salt length in <c>CK_RSA_PKCS_PSS_PARAMS</c>. A refused vector is
/// <c>CKR_SIGNATURE_INVALID</c> or <c>CKR_SIGNATURE_LEN_RANGE</c>; any other code is a wrong answer.
/// </remarks>
internal static class WycheproofRsaPssTestCases
{
    public static TheoryData<string, string> Groups =>
        [.. RsaPssVerifications.Select(v => v.File).Distinct().SelectMany(f => new[] { (f, "combined"), (f, "raw") })];

    // declared gives the reason a backend gets a vector wrong, or null when it gets it right; notTakenBecause declares
    // that the backend refuses the whole run as something it does not take (see WycheproofVerdicts).
    internal static void Assert_RsaPss_Verification_Wycheproof(
        IPkcs11Backend backend, string file, string leg, Func<RsaPssVerification, string?>? declared = null, string? notTakenBecause = null)
    {
        List<RsaPssVerification> vectors = [.. RsaPssVerifications.Where(v => v.File == file)];
        Assert.NotEmpty(vectors);
        backend.RequireMechanism(leg == "raw" ? CKM.CKM_RSA_PKCS_PSS : Combined(vectors[0].Sha));

        var verdicts = new WycheproofVerdicts($"{file} ({leg})");
        Run(backend, vectors, leg, (v, outcome) => verdicts.Record(v.TcId, v.Comment, v.Result, outcome, declared?.Invoke(v)));
        verdicts.AssertAllRight(notTakenBecause);
    }

    // Runs each vector in one session, importing each group's public key once, and reports its outcome.
    internal static void Run(IPkcs11Backend backend, IEnumerable<RsaPssVerification> vectors, string leg, Action<RsaPssVerification, string> outcome) =>
        AcvpKnownAnswerTestCases.WithSession(backend, session =>
        {
            foreach (var group in vectors.GroupBy(v => (Convert.ToHexString(v.Modulus), Convert.ToHexString(v.PublicExponent))))
            {
                ObjectHandle pub = ImportPublicKey(session, group.First().Modulus, group.First().PublicExponent);
                try
                {
                    foreach (RsaPssVerification v in group)
                        outcome(v, Verify(session, pub, v, leg));
                }
                finally { session.DestroyObject(pub); }
            }
        });

    private static string Verify(Pkcs11SessionCore session, ObjectHandle pub, RsaPssVerification v, string leg)
    {
        var parameters = new CkmRsaPkcsPssParams(Hash(v.Sha), Mgf(v.MgfSha), v.SaltLength);
        (Mechanism mechanism, byte[] data) = leg == "raw"
            ? (new Mechanism(CKM.CKM_RSA_PKCS_PSS, parameters), Digest(v.Sha, v.Message))
            : (new Mechanism(Combined(v.Sha), parameters), v.Message);
        try
        {
            return session.Verify(mechanism, pub, data, v.Signature) ? WycheproofVerdicts.Verified : WycheproofVerdicts.Refused;
        }
        catch (Pkcs11Exception ex)
        {
            return $"C_Verify answered {ex.ReturnValue}";
        }
    }

    private static ObjectHandle ImportPublicKey(Pkcs11SessionCore session, byte[] modulus, byte[] exponent)
    {
        // Wycheproof writes the modulus as a signed integer, with a leading zero byte; CKA_MODULUS is unsigned.
        byte[] n = modulus.Length > 1 && modulus[0] == 0 ? modulus[1..] : modulus;
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var mod = new ObjectAttribute(CKA.CKA_MODULUS, n);
        using var exp = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, exponent);
        return session.CreateObject([cls, type, token, verify, mod, exp]);
    }

    // Unknown hash names fail loudly, so a vector file added later cannot run under the wrong hash.
    private static CKM Combined(string sha) => sha switch
    {
        "SHA-256" => CKM.CKM_SHA256_RSA_PKCS_PSS,
        "SHA-512" => CKM.CKM_SHA512_RSA_PKCS_PSS,
        _ => throw new ArgumentOutOfRangeException(nameof(sha), sha, null),
    };

    private static CKM Hash(string sha) => sha switch
    {
        "SHA-256" => CKM.CKM_SHA256,
        "SHA-512" => CKM.CKM_SHA512,
        _ => throw new ArgumentOutOfRangeException(nameof(sha), sha, null),
    };

    private static CKG Mgf(string sha) => sha switch
    {
        "SHA-256" => CKG.CKG_MGF1_SHA256,
        "SHA-512" => CKG.CKG_MGF1_SHA512,
        _ => throw new ArgumentOutOfRangeException(nameof(sha), sha, null),
    };

    private static byte[] Digest(string sha, byte[] message) => sha switch
    {
        "SHA-256" => SHA256.HashData(message),
        "SHA-512" => SHA512.HashData(message),
        _ => throw new ArgumentOutOfRangeException(nameof(sha), sha, null),
    };
}
