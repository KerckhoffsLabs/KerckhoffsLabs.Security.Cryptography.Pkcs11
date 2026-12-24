using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>
/// ML-KEM.Decaps (FIPS 203 §7.3) of an imported decapsulation key, against the Wycheproof
/// <c>mlkem_{512,768,1024}_semi_expanded_decaps_test.json</c> vectors (see <see cref="WycheproofVectors"/>) and the
/// CCTV <c>strcmp</c> and <c>unluckysample</c> vectors (see <see cref="CctvVectors"/>). Where the NIST ACVP cases in
/// <see cref="AcvpKnownAnswerTestCases"/> are a valid decapsulation and a modified ciphertext, these aim at what
/// implementations get wrong: a ciphertext whose re-encryption differs only after a zero byte (a strcmp()-style
/// comparison skips the implicit rejection), keys whose matrix expansion needs an unusually long XOF output, keys
/// crafted so that a faulty re-encryption comparison accepts a modified ciphertext, keys and ciphertexts one byte
/// short or long, and keys that fail the FIPS 203 §7.3 hash check, H(ek) not the hash the key carries.
/// </summary>
/// <remarks>
/// A valid case must decapsulate to the published K, the implicit-rejection secret where the ciphertext does not
/// re-encrypt. An invalid one must be refused: a key at import (<c>CKR_ATTRIBUTE_VALUE_INVALID</c> or
/// <c>CKR_KEY_SIZE_RANGE</c>), or by <c>C_DecapsulateKey</c>: <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or
/// <c>CKR_WRAPPED_KEY_INVALID</c> for a ciphertext (PKCS#11 v3.2 §5.18.11), and any refusal but
/// <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c> for a key that fails the hash check, which has no code of its own. A secret from an invalid case, or any other code, is a wrong answer.
/// </remarks>
internal static class WycheproofMlKemTestCases
{
    public static TheoryData<string> ParameterSets => ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    public static TheoryData<string, string> CctvCases =>
        [.. CctvVectors.MlKemDecapsulations.Select(v => (v.Kind, v.ParameterSet))];

    private static readonly CKR[] KeyRefusals = [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_KEY_SIZE_RANGE];
    // PKCS#11 v3.2 §5.18.11 gives C_DecapsulateKey the codes of C_UnwrapKey for a bad ciphertext.
    private static readonly CKR[] CiphertextRefusals = [CKR.CKR_WRAPPED_KEY_LEN_RANGE, CKR.CKR_WRAPPED_KEY_INVALID];

    // declared gives the reason a backend gets a vector wrong, or null when it gets it right; notTakenBecause declares
    // that the backend refuses the whole run as something it does not take (see WycheproofVerdicts).
    internal static void Assert_MlKem_Decapsulation_Wycheproof(
        IPkcs11Backend backend, string parameterSet, Func<WycheproofVectors.MlKemDecapsulation, string?>? declared = null, string? notTakenBecause = null)
    {
        RequireParameterSet(backend, parameterSet);
        List<WycheproofVectors.MlKemDecapsulation> vectors = [.. WycheproofVectors.MlKemDecapsulations.Where(v => v.ParameterSet == parameterSet)];
        Assert.NotEmpty(vectors);

        var verdicts = new WycheproofVerdicts($"{parameterSet} decapsulation");
        Run(backend, vectors, (v, outcome) => verdicts.Record(v.TcId, v.Comment, v.Result, outcome, declared?.Invoke(v)));
        verdicts.AssertAllRight(notTakenBecause);
    }

    // Runs each vector in one session and reports its outcome: "verified" for the published K, "refused" for a
    // refusal the vector allows.
    internal static void Run(
        IPkcs11Backend backend, IEnumerable<WycheproofVectors.MlKemDecapsulation> vectors, Action<WycheproofVectors.MlKemDecapsulation, string> outcome) =>
        AcvpKnownAnswerTestCases.WithSession(backend, session =>
        {
            foreach (WycheproofVectors.MlKemDecapsulation v in vectors)
                outcome(v, Decapsulate(session, v.ParameterSet, v.Dk, v.C, v.K, v.Flags));
        });

    // The CCTV vector of the kind decapsulates to its K: the implicit-rejection secret for strcmp, the encapsulated
    // one for unluckysample.
    internal static void Assert_MlKem_Decapsulation_Cctv(IPkcs11Backend backend, string kind, string parameterSet)
    {
        RequireParameterSet(backend, parameterSet);
        CctvVectors.MlKemDecapsulation v = CctvVectors.MlKemDecapsulations.Single(c => c.Kind == kind && c.ParameterSet == parameterSet);
        AcvpKnownAnswerTestCases.WithSession(backend, session =>
        {
            string outcome = Decapsulate(session, parameterSet, v.Dk, v.C, v.K, []);
            Assert.True(outcome == WycheproofVerdicts.Verified, $"CCTV {v.File}: {outcome}.");
        });
    }

    private static string Decapsulate(Pkcs11SessionCore session, string parameterSet, byte[] dk, byte[] c, byte[] k, string[] flags)
    {
        ObjectHandle priv;
        try
        {
            priv = AcvpKnownAnswerTestCases.ImportPrivateKey(session, CKK.CKK_ML_KEM, (ulong)Ckp(parameterSet), dk, CKA.CKA_DECAPSULATE);
        }
        catch (Pkcs11Exception ex) when (KeyRefusals.Contains(ex.ReturnValue)
            && (flags.Contains("IncorrectDecapsulationKeyLength") || flags.Contains("InvalidDecapsulationKey")))
        {
            return WycheproofVerdicts.Refused;
        }
        catch (Pkcs11Exception ex)
        {
            return $"importing the decapsulation key answered {ex.ReturnValue}";
        }

        try
        {
            ObjectHandle secret = AcvpKnownAnswerTestCases.DecapsulateToReadableSecret(session, priv, c);
            try
            {
                using var attrs = session.GetAttributeValue(secret, [CKA.CKA_VALUE]);
                byte[] value = attrs[0].GetValueAsByteArray();
                if (k.Length == 0)
                    return $"C_DecapsulateKey gave a secret ({Convert.ToHexString(value)})";
                return CryptographicOperations.FixedTimeEquals(value, k) ? WycheproofVerdicts.Verified : $"C_DecapsulateKey gave another secret ({Convert.ToHexString(value)})";
            }
            finally { session.DestroyObject(secret); }
        }
        catch (Pkcs11Exception ex) when ((flags.Contains("IncorrectCiphertextLength") && CiphertextRefusals.Contains(ex.ReturnValue))
            || (flags.Contains("InvalidDecapsulationKey") && ex.ReturnValue != CKR.CKR_KEY_FUNCTION_NOT_PERMITTED))
        {
            return WycheproofVerdicts.Refused;
        }
        catch (Pkcs11Exception ex)
        {
            return $"C_DecapsulateKey answered {ex.ReturnValue}";
        }
        finally { session.DestroyObject(priv); }
    }

    private static void RequireParameterSet(IPkcs11Backend backend, string parameterSet) =>
        backend.RequireMlKemParameterSet(parameterSet switch
        {
            "ML-KEM-512" => MLKemAlgorithm.MLKem512.EncapsulationKeySizeInBytes,
            "ML-KEM-768" => MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes,
            "ML-KEM-1024" => MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes,
            _ => throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, null),
        });

    private static CkpMlKem Ckp(string parameterSet) => parameterSet switch
    {
        "ML-KEM-512" => CkpMlKem.CKP_ML_KEM_512,
        "ML-KEM-768" => CkpMlKem.CKP_ML_KEM_768,
        "ML-KEM-1024" => CkpMlKem.CKP_ML_KEM_1024,
        _ => throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, null),
    };
}
