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
/// Pure EdDSA verification against the Wycheproof <c>ed25519_test.json</c> and <c>ed448_test.json</c> vectors (see
/// <see cref="WycheproofVectors"/>). Besides valid signatures and RFC 8032's known answers, they hold what a verifier
/// must refuse: s replaced by s + L or a larger multiple (RFC 8032 §5.1.7 requires s &lt; L, and accepting it makes
/// signatures malleable), R or s not canonically encoded, r and s of special values, signatures truncated or with
/// bytes appended, and Ed448ctx signatures offered as pure Ed448. Ed25519 also has small-order and mixed-order
/// public keys, which Wycheproof marks acceptable either way, but for the mixed-order signature that fails both the
/// cofactored and the cofactorless equation (tcId 210), which is invalid.
/// </summary>
/// <remarks>
/// <c>CKM_EDDSA</c> takes no parameters for pure Ed25519; pure Ed448 is <c>CK_EDDSA_PARAMS</c> with phFlag false
/// and no context (PKCS#11 v3.2 §6.3.15). A refused vector is <c>CKR_SIGNATURE_INVALID</c> or
/// <c>CKR_SIGNATURE_LEN_RANGE</c>, or, for a public key with a small-order component, a refusal to import it
/// (<c>CKR_ATTRIBUTE_VALUE_INVALID</c>); any other code is a wrong answer.
/// </remarks>
internal static class WycheproofEdDsaTestCases
{
    public static TheoryData<string> Curves => ["Ed25519", "Ed448"];

    private static readonly string[] SmallOrderKeys = ["SmallOrderPublicKey", "MixedOrderPublicKey"];

    // declared gives the reason a backend gets a vector wrong, or null when it gets it right; notTakenBecause declares
    // that the backend refuses the whole run as something it does not take (see WycheproofVerdicts).
    internal static void Assert_EdDsa_Verification_Wycheproof(
        IPkcs11Backend backend, string curve, Func<EdDsaVerification, string?>? declared = null, string? notTakenBecause = null)
    {
        backend.RequireMechanism(CKM.CKM_EDDSA);
        List<EdDsaVerification> vectors = [.. EdDsaVerifications.Where(v => v.Curve == curve)];
        Assert.NotEmpty(vectors);

        var verdicts = new WycheproofVerdicts(curve);
        Run(backend, vectors, (v, outcome) => verdicts.Record(v.TcId, v.Comment, v.Result, outcome, declared?.Invoke(v)));
        verdicts.AssertAllRight(notTakenBecause);
    }

    // Runs each vector in one session, importing each group's public key once, and reports its outcome.
    internal static void Run(IPkcs11Backend backend, IEnumerable<EdDsaVerification> vectors, Action<EdDsaVerification, string> outcome) =>
        AcvpKnownAnswerTestCases.WithSession(backend, session =>
        {
            foreach (var group in vectors.GroupBy(v => Convert.ToHexString(v.PublicKey)))
            {
                EdDsaVerification first = group.First();
                ObjectHandle pub;
                try
                {
                    pub = ImportPublicKey(session, backend, first.Curve, first.PublicKey);
                }
                catch (Pkcs11Exception ex)
                {
                    foreach (EdDsaVerification v in group)
                    {
                        bool refusal = ex.ReturnValue == CKR.CKR_ATTRIBUTE_VALUE_INVALID && v.Flags.Any(SmallOrderKeys.Contains);
                        outcome(v, refusal ? WycheproofVerdicts.Refused : $"importing the public key answered {ex.ReturnValue}");
                    }
                    continue;
                }
                try
                {
                    var eddsa = first.Curve == "Ed448" ? new Mechanism(CKM.CKM_EDDSA, new CkmEddsaParams(phFlag: false)) : new Mechanism(CKM.CKM_EDDSA);
                    foreach (EdDsaVerification v in group)
                        outcome(v, Verify(session, pub, eddsa, v));
                }
                finally { session.DestroyObject(pub); }
            }
        });

    private static string Verify(Pkcs11SessionCore session, ObjectHandle pub, Mechanism eddsa, EdDsaVerification v)
    {
        try
        {
            return session.Verify(eddsa, pub, v.Message, v.Signature) ? WycheproofVerdicts.Verified : WycheproofVerdicts.Refused;
        }
        catch (Pkcs11Exception ex)
        {
            return $"C_Verify answered {ex.ReturnValue}";
        }
    }

    // CKA_EC_PARAMS is the curve's OID; CKA_EC_POINT the encoded key, raw or in a DER OCTET STRING as the backend
    // takes it (IPkcs11Backend.EcxPointIsDerEncoded).
    private static ObjectHandle ImportPublicKey(Pkcs11SessionCore session, IPkcs11Backend backend, string curve, byte[] point)
    {
        byte[] oid = curve == "Ed448" ? [0x06, 0x03, 0x2B, 0x65, 0x71] : [0x06, 0x03, 0x2B, 0x65, 0x70];
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var parameters = new ObjectAttribute(CKA.CKA_EC_PARAMS, oid);
        using var ec = new ObjectAttribute(CKA.CKA_EC_POINT, backend.EcxPointIsDerEncoded ? [0x04, (byte)point.Length, .. point] : point);
        return session.CreateObject([cls, type, token, verify, parameters, ec]);
    }
}
