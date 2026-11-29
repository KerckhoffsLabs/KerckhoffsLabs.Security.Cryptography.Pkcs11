using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Catalogue;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Policy;

/// <summary>
/// Keeps the generated policy catalogue documentation — <c>docs/guide/policies/recommended.md</c>,
/// <c>docs/guide/policies/nist-approved.md</c> and <c>docs/guide/policies/cnsa-2.0.md</c> — byte-for-byte in sync with what
/// <see cref="PolicyCatalogueMarkdown"/> renders from the real <c>Recommended</c>/<c>NistApproved</c>/<c>Cnsa20</c> catalogues.
/// </summary>
/// <remarks>
/// Run with the <c>UPDATE_POLICY_DOCS=1</c> environment variable set to regenerate the committed files
/// instead of asserting against them (the test still passes in that mode). Without it — which is every CI
/// run, since CI never sets it — this test only reads the committed files and never writes: a stale file
/// fails the assertion rather than silently rewriting itself.
/// </remarks>
public sealed class PolicyDocsAreCurrentTests
{
    private const string UpdateEnvironmentVariable = "UPDATE_POLICY_DOCS";

    public static TheoryData<string, string> Pages => new()
    {
        { "Recommended", "docs/guide/policies/recommended.md" },
        { "NistApproved", "docs/guide/policies/nist-approved.md" },
        { "Cnsa20", "docs/guide/policies/cnsa-2.0.md" },
    };

    private static PolicyCatalogue CatalogueFor(string policyName) => policyName switch
    {
        "Recommended" => CryptoPolicy.Recommended.Catalogue,
        "NistApproved" => CryptoPolicy.NistApproved.Catalogue,
        "Cnsa20" => CryptoPolicy.Cnsa20.Catalogue,
        _ => throw new ArgumentOutOfRangeException(nameof(policyName)),
    };

    [Theory]
    [MemberData(nameof(Pages))]
    public void GeneratedDoc_MatchesTheCommittedFile(string policyName, string relativePath)
    {
        string repoRoot = RepositoryRoot.Find();
        string path = Path.Join(repoRoot, relativePath.Replace('/', Path.DirectorySeparatorChar));
        string rendered = PolicyCatalogueMarkdown.Render(CatalogueFor(policyName), policyName);
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

        if (Environment.GetEnvironmentVariable(UpdateEnvironmentVariable) == "1")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, rendered, utf8NoBom);
            return;
        }

        Assert.True(File.Exists(path), $"{relativePath} does not exist; run with {UpdateEnvironmentVariable}=1 to regenerate.");
        byte[] committed = File.ReadAllBytes(path);
        byte[] expected = utf8NoBom.GetBytes(rendered);
        Assert.True(
            committed.AsSpan().SequenceEqual(expected),
            $"{relativePath} is stale (the {policyName} catalogue changed); run with {UpdateEnvironmentVariable}=1 to regenerate.");
    }
}
