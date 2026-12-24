using System.Reflection;
using System.Text.Json;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;

/// <summary>
/// Reads the C2SP CCTV test vectors embedded under <c>Support/Vectors/Cctv</c>. CCTV ships its ML-KEM vectors as
/// <c>name = value</c> text files; each embedded file gathers one kind of them in the Wycheproof layout, naming its
/// source files and commit, with the values verbatim. CCTV's ML-KEM vectors are CC0 1.0 (<c>ML-KEM/README.md</c>).
/// </summary>
internal static class CctvVectors
{
    // ML-KEM.Decaps (FIPS 203 §7.3) of c under the expanded decapsulation key dk gives K: the encapsulated secret
    // for a well-formed ciphertext, or the implicit-rejection secret J(z‖c) for one that does not re-encrypt.
    internal sealed record MlKemDecapsulation(string Kind, string ParameterSet, string File, byte[] Dk, byte[] C, byte[] K);

    public static IReadOnlyList<string> MlKemKinds { get; } = ["strcmp", "unluckysample"];

    internal static IReadOnlyList<MlKemDecapsulation> MlKemDecapsulations { get; } =
        [.. MlKemKinds.SelectMany(kind => Cases($"mlkem_{kind}", (g, t) => new MlKemDecapsulation(
            kind, Str(g, "parameterSet"), Str(t, "file"), Hex(t, "dk"), Hex(t, "c"), Hex(t, "K"))))];

    private static List<T> Cases<T>(string name, Func<JsonElement, JsonElement, T> read)
    {
        using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream($"Cctv.{name}.json")
            ?? throw new InvalidOperationException($"Embedded CCTV vectors Cctv.{name}.json are missing.");
        using JsonDocument doc = JsonDocument.Parse(stream);
        List<T> cases = [];
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
            foreach (JsonElement test in group.GetProperty("tests").EnumerateArray())
                cases.Add(read(group, test));
        return cases;
    }

    private static string Str(JsonElement e, string name) => e.GetProperty(name).GetString() ?? "";
    private static byte[] Hex(JsonElement e, string name) => Convert.FromHexString(Str(e, name));
}
