namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Architecture;

/// <summary>
/// An <c>ObjectAttribute</c>'s value buffer reaches native code only under a counted use. In the library's source, the
/// one way to take a use for a native call is <c>ObjectAttribute.Lend</c>, which only <c>TemplateLease</c> calls; the
/// raw, unleased copy of the struct (<c>DangerousCkAttribute</c>) is the tests' alone; and no template is rooted with
/// <c>GC.KeepAlive</c> instead, which keeps a finalizer away but not a <c>Dispose</c> on another thread. Comments are
/// not code and are skipped.
/// </summary>
public sealed class TemplateLeaseArchitectureTests
{
    private static readonly string LibraryRoot =
        Path.Join(RepositoryRoot.Find(), "src", "KerckhoffsLabs.Security.Cryptography.Pkcs11");

    [Fact]
    public void UnleasedAttributeStruct_IsNeverUsedByTheLibrary()
        => AssertNone(line => line.Contains("DangerousCkAttribute", StringComparison.Ordinal),
            allowedIn: ["Objects/ObjectAttribute.cs"],
            "the unleased CK_ATTRIBUTE copy, outside ObjectAttribute; build the template with TemplateLease.Of instead");

    [Fact]
    public void AttributesAreLentOnlyByTemplateLease()
        => AssertNone(line => line.Contains(".Lend(", StringComparison.Ordinal),
            allowedIn: ["Objects/TemplateLease.cs"],
            "ObjectAttribute.Lend outside TemplateLease; build the template with TemplateLease.Of instead");

    [Fact]
    public void NoTemplateIsRootedWithKeepAlive()
        => AssertNone(line => line.Contains("GC.KeepAlive(", StringComparison.Ordinal)
                && (line.Contains("ttribute", StringComparison.Ordinal) || line.Contains("emplate", StringComparison.Ordinal)
                    || line.Contains("efaults", StringComparison.Ordinal)),
            allowedIn: [],
            "a template rooted with GC.KeepAlive, which does not hold off a concurrent Dispose; hold a TemplateLease instead");

    // Guards the scan itself: the lease is found where it is used, so an empty list above means "no use", not "the
    // scanner stopped looking".
    [Fact]
    public void Scan_FindsTheLeaseWhereItIsUsed()
        => Assert.Contains(Lines(line => line.Contains("TemplateLease.Of(", StringComparison.Ordinal)),
            l => l.File == "Internal/Pkcs11SessionCore.Objects.cs");

    private static void AssertNone(Func<string, bool> matches, string[] allowedIn, string what)
    {
        string[] violations = [.. Lines(matches)
            .Where(l => !allowedIn.Contains(l.File))
            .Select(l => $"{l.File}:{l.Number}: {l.Text}")];
        Assert.True(violations.Length == 0, $"Found {what}:\n" + string.Join("\n", violations));
    }

    private static IEnumerable<(string File, int Number, string Text)> Lines(Func<string, bool> matches)
    {
        char sep = Path.DirectorySeparatorChar;
        return Directory.EnumerateFiles(LibraryRoot, "*.cs", SearchOption.AllDirectories)
            .Where(path => !path.Contains($"{sep}obj{sep}", StringComparison.Ordinal)
                && !path.Contains($"{sep}bin{sep}", StringComparison.Ordinal))
            .SelectMany(path => File.ReadLines(path).Select((line, index) =>
                (File: Path.GetRelativePath(LibraryRoot, path).Replace(sep, '/'), Number: index + 1, Text: line.Trim())))
            .Where(l => !l.Text.StartsWith("//", StringComparison.Ordinal) && matches(l.Text));
    }
}
