using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Quirks;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Docs;

/// <summary>
/// Keeps the module-behaviour matrix in <c>docs/guide/module-behavior.md</c> the one <see cref="ModuleBehaviorMatrix"/>
/// renders from the backend fixtures' declarations, which <c>ModuleBehaviorTests_*</c> assert against each module.
/// </summary>
/// <remarks>
/// Run with <c>UPDATE_MODULE_BEHAVIOR_DOCS=1</c> to rewrite the block between the markers instead of asserting (the
/// rest of the page is left alone). CI never sets it, so a stale page fails.
/// </remarks>
public sealed class ModuleBehaviorDocsAreCurrentTests
{
    private const string UpdateEnvironmentVariable = "UPDATE_MODULE_BEHAVIOR_DOCS";
    private const string RelativePath = "docs/guide/module-behavior.md";

    [Fact]
    public void Matrix_MatchesTheDeclarations()
    {
        string path = Path.Join(RepositoryRoot.Find(), RelativePath.Replace('/', Path.DirectorySeparatorChar));
        string page = File.ReadAllText(path).ReplaceLineEndings("\n");
        int begin = page.IndexOf(ModuleBehaviorMatrix.Begin, StringComparison.Ordinal);
        int end = page.IndexOf(ModuleBehaviorMatrix.End, StringComparison.Ordinal);
        Assert.True(begin >= 0 && end > begin, $"{RelativePath} lacks the generated block's markers.");

        string committed = page[begin..(end + ModuleBehaviorMatrix.End.Length)];
        string rendered = ModuleBehaviorMatrix.Render();
        if (Environment.GetEnvironmentVariable(UpdateEnvironmentVariable) == "1")
        {
            File.WriteAllText(path, page[..begin] + rendered + page[(end + ModuleBehaviorMatrix.End.Length)..],
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return;
        }

        Assert.True(committed == rendered,
            $"{RelativePath} is stale (a backend's declared module behaviour changed); run with {UpdateEnvironmentVariable}=1 to regenerate.\n{rendered}");
    }
}
