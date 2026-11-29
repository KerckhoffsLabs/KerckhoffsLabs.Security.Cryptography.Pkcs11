namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Architecture;

/// <summary>
/// The library builds its tables once, at load or first use, so it keeps them in plain dictionaries and sets behind
/// <c>Common/ReadOnlyTable.cs</c> rather than in <c>System.Collections.Frozen</c>, whose freezing costs more than it
/// saves on tables that size (CP-029). A <c>Frozen</c> collection in the library's source fails here; comments are not
/// code and are skipped.
/// </summary>
public sealed class NoFrozenCollectionsTests
{
    private static readonly string LibraryRoot =
        Path.Join(RepositoryRoot.Find(), "src", "KerckhoffsLabs.Security.Cryptography.Pkcs11");

    [Fact]
    public void Library_UsesNoFrozenCollection()
    {
        char sep = Path.DirectorySeparatorChar;
        string[] violations = [.. Directory.EnumerateFiles(LibraryRoot, "*.cs", SearchOption.AllDirectories)
            .Where(path => !path.Contains($"{sep}obj{sep}", StringComparison.Ordinal)
                && !path.Contains($"{sep}bin{sep}", StringComparison.Ordinal))
            .SelectMany(path => File.ReadLines(path).Select((line, index) => (path, line, number: index + 1)))
            .Where(l => !l.line.TrimStart().StartsWith("//", StringComparison.Ordinal)
                && (l.line.Contains("System.Collections.Frozen", StringComparison.Ordinal)
                    || l.line.Contains("ToFrozen", StringComparison.Ordinal)))
            .Select(l => $"{Path.GetRelativePath(LibraryRoot, l.path)}:{l.number}: {l.line.Trim()}")];

        Assert.True(violations.Length == 0,
            "Frozen collections in the library; build a ReadOnlyTable or ReadOnlyHashSet instead (CP-029):\n" +
            string.Join("\n", violations));
    }
}
