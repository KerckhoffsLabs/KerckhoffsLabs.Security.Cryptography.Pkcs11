using System.Reflection;
using System.Text.Json;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;

/// <summary>
/// Reads the C2SP Wycheproof test vectors embedded under <c>Support/Vectors/Wycheproof</c>. Each file is a verbatim copy,
/// or a subset, of one Wycheproof <c>testvectors_v1</c> file, naming its source file and commit, and saying how it was
/// cut down. Cases keep their Wycheproof <c>tcId</c>, so a failure names the published test case. Wycheproof is
/// Apache-2.0 (its <c>LICENSE</c> at that commit).
/// </summary>
internal static class WycheproofVectors
{
    // An ML-DSA (FIPS 204) verification: the published signature over msg, under the public key and the context (empty
    // when the case gives none), must verify when Result is "valid" and must not when it is "invalid".
    internal sealed record MlDsaVerification(
        string ParameterSet, int TcId, string Comment, string Result, string[] Flags, byte[] PublicKey, byte[] Message, byte[] Context,
        byte[] Signature)
    {
        public bool Valid => Result == "valid";
    }

    // A raw stream-cipher case: msg encrypted from the initial block counter (little-endian, CounterSize bits) under the
    // key and IV is ct when Result is "valid". An "invalid" case needs a block past the counter's last value, so it
    // must be refused rather than wrap the counter.
    internal sealed record StreamCipherCase(
        string Algorithm, int CounterSize, int TcId, string Comment, string Result, byte[] Key, byte[] Iv, byte[] InitialCounter,
        byte[] Message, byte[] Ciphertext)
    {
        public bool Valid => Result == "valid";
    }

    // An RSASSA-PSS verification (RFC 8017 §8.1.2): the published signature over msg, under the group's public key, with
    // the group's hash, MGF1 hash and salt length.
    internal sealed record RsaPssVerification(
        string File, string Sha, string MgfSha, int SaltLength, int TcId, string Comment, string Result, string[] Flags,
        byte[] Modulus, byte[] PublicExponent, byte[] Message, byte[] Signature)
    {
        public bool Valid => Result == "valid";
        public bool Acceptable => Result == "acceptable";
    }

    // An ECDSA verification with an IEEE P1363 (r‖s) signature, the form CKM_ECDSA takes: the published signature
    // over msg, hashed with the group's sha, under the group's uncompressed public point.
    internal sealed record EcdsaVerification(
        string File, string Curve, string Sha, int TcId, string Comment, string Result, string[] Flags, byte[] PublicPoint,
        byte[] Message, byte[] Signature)
    {
        public bool Valid => Result == "valid";
        public bool Acceptable => Result == "acceptable";
    }

    // A pure EdDSA verification (RFC 8032 §5.1.7 / §5.2.7): the published signature over msg under the group's
    // encoded public key.
    internal sealed record EdDsaVerification(
        string Curve, int TcId, string Comment, string Result, string[] Flags, byte[] PublicKey, byte[] Message, byte[] Signature)
    {
        public bool Valid => Result == "valid";
        public bool Acceptable => Result == "acceptable";
    }

    // An ML-KEM.Decaps (FIPS 203 §7.3) with an expanded decapsulation key: a valid case decapsulates c to K; an
    // invalid one has a key or ciphertext of the wrong length, or a key that fails the FIPS 203 §7.3 hash check, and
    // must be refused.
    internal sealed record MlKemDecapsulation(
        string ParameterSet, int TcId, string Comment, string Result, string[] Flags, byte[] Dk, byte[] C, byte[] K)
    {
        public bool Valid => Result == "valid";
    }

    internal static IReadOnlyList<RsaPssVerification> RsaPssVerifications { get; } =
        [.. RsaPss("rsa_pss_2048_sha256_mgf1_0_test.subset"),
         .. RsaPss("rsa_pss_2048_sha256_mgf1_32_test.subset"),
         .. RsaPss("rsa_pss_4096_sha512_mgf1_64_test.subset")];

    internal static IReadOnlyList<EcdsaVerification> EcdsaVerifications { get; } =
        [.. Ecdsa("ecdsa_secp384r1_sha512_p1363_test.subset"),
         .. Ecdsa("ecdsa_secp521r1_sha512_p1363_test.subset")];

    internal static IReadOnlyList<EdDsaVerification> EdDsaVerifications { get; } =
        [.. EdDsa("Ed25519", "ed25519_test.subset"),
         .. EdDsa("Ed448", "ed448_test.subset")];

    internal static IReadOnlyList<MlKemDecapsulation> MlKemDecapsulations { get; } =
        [.. MlKem("mlkem_512_semi_expanded_decaps_test"),
         .. MlKem("mlkem_768_semi_expanded_decaps_test"),
         .. MlKem("mlkem_1024_semi_expanded_decaps_test")];

    internal static IReadOnlyList<MlDsaVerification> MlDsaVerifications { get; } =
        [.. MlDsa("ML-DSA-44", "mldsa_44_verify_test.subset"),
         .. MlDsa("ML-DSA-65", "mldsa_65_verify_test.subset"),
         .. MlDsa("ML-DSA-87", "mldsa_87_verify_test.subset")];

    internal static IReadOnlyList<StreamCipherCase> ChaCha20Counter { get; } =
        Cases("chacha20_counter_test", (g, t) => new StreamCipherCase(
            Str(g, "algorithm"), Int(g, "counterSize"), Int(t, "tcId"), Str(t, "comment"), Str(t, "result"), Hex(t, "key"), Hex(t, "iv"),
            Hex(t, "initialCounter"), Hex(t, "msg"), t.TryGetProperty("ct", out JsonElement ct) ? Convert.FromHexString(ct.GetString() ?? "") : []));

    private static List<MlDsaVerification> MlDsa(string parameterSet, string file) =>
        Cases(file, (g, t) => new MlDsaVerification(
            parameterSet, Int(t, "tcId"), Str(t, "comment"), Str(t, "result"),
            [.. t.GetProperty("flags").EnumerateArray().Select(f => f.GetString() ?? "")],
            Hex(g, "publicKey"), Hex(t, "msg"), t.TryGetProperty("ctx", out JsonElement ctx) ? Convert.FromHexString(ctx.GetString() ?? "") : [],
            Hex(t, "sig")));

    private static List<RsaPssVerification> RsaPss(string file) =>
        Cases(file, (g, t) => new RsaPssVerification(
            file.Replace(".subset", "", StringComparison.Ordinal), Str(g, "sha"), Str(g, "mgfSha"), Int(g, "sLen"), Int(t, "tcId"), Str(t, "comment"), Str(t, "result"), Flags(t),
            Hex(g.GetProperty("publicKey"), "modulus"), Hex(g.GetProperty("publicKey"), "publicExponent"), Hex(t, "msg"), Hex(t, "sig")));

    private static List<EcdsaVerification> Ecdsa(string file) =>
        Cases(file, (g, t) => new EcdsaVerification(
            file.Replace(".subset", "", StringComparison.Ordinal), Str(g.GetProperty("publicKey"), "curve"), Str(g, "sha"), Int(t, "tcId"), Str(t, "comment"), Str(t, "result"), Flags(t),
            Hex(g.GetProperty("publicKey"), "uncompressed"), Hex(t, "msg"), Hex(t, "sig")));

    private static List<EdDsaVerification> EdDsa(string curve, string file) =>
        Cases(file, (g, t) => new EdDsaVerification(
            curve, Int(t, "tcId"), Str(t, "comment"), Str(t, "result"), Flags(t), Hex(g.GetProperty("publicKey"), "pk"), Hex(t, "msg"),
            Hex(t, "sig")));

    private static List<MlKemDecapsulation> MlKem(string file) =>
        Cases(file, (g, t) => new MlKemDecapsulation(
            Str(g, "parameterSet"), Int(t, "tcId"), Str(t, "comment"), Str(t, "result"), Flags(t), Hex(t, "dk"), Hex(t, "c"),
            t.TryGetProperty("K", out JsonElement k) ? Convert.FromHexString(k.GetString() ?? "") : []));

    private static string[] Flags(JsonElement t) => [.. t.GetProperty("flags").EnumerateArray().Select(f => f.GetString() ?? "")];

    private static List<T> Cases<T>(string name, Func<JsonElement, JsonElement, T> read)
    {
        using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream($"Wycheproof.{name}.json")
            ?? throw new InvalidOperationException($"Embedded Wycheproof vectors Wycheproof.{name}.json are missing.");
        using JsonDocument doc = JsonDocument.Parse(stream);
        List<T> cases = [];
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
            foreach (JsonElement test in group.GetProperty("tests").EnumerateArray())
                cases.Add(read(group, test));
        return cases;
    }

    private static int Int(JsonElement e, string name) => e.GetProperty(name).GetInt32();
    private static string Str(JsonElement e, string name) => e.GetProperty(name).GetString() ?? "";
    private static byte[] Hex(JsonElement e, string name) => Convert.FromHexString(Str(e, name));
}
