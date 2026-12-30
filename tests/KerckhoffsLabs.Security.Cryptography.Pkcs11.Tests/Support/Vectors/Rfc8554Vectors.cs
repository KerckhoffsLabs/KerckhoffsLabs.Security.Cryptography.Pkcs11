using System.Reflection;
using System.Text.Json;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;

/// <summary>
/// Reads the HSS test cases of RFC 8554 Appendix F, embedded under <c>Support/Vectors/Rfc8554</c>: for each, the HSS
/// public key (RFC 8554 §6.1, u32 L || the top LMS public key), the message and its HSS signature (§6.2), the RFC's
/// hexadecimal elements concatenated verbatim.
/// </summary>
internal static class Rfc8554Vectors
{
    internal sealed record HssTestCase(string Name, byte[] PublicKey, byte[] Message, byte[] Signature);

    internal static IReadOnlyList<HssTestCase> HssTestCases { get; } = Read();

    private static List<HssTestCase> Read()
    {
        using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Rfc8554.hss_test_cases.json")
            ?? throw new InvalidOperationException("Embedded RFC 8554 vectors Rfc8554.hss_test_cases.json are missing.");
        using JsonDocument doc = JsonDocument.Parse(stream);
        return [.. doc.RootElement.GetProperty("tests").EnumerateArray().Select(t => new HssTestCase(
            Str(t, "name"), Hex(t, "publicKey"), Hex(t, "message"), Hex(t, "signature")))];
    }

    private static string Str(JsonElement e, string name) => e.GetProperty(name).GetString() ?? "";
    private static byte[] Hex(JsonElement e, string name) => Convert.FromHexString(Str(e, name));
}
