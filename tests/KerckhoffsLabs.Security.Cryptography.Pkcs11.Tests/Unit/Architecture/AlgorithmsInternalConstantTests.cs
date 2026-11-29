using System.Reflection;
using System.Text.RegularExpressions;
using static KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.LayerDependencies;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Architecture;

/// <summary>
/// Covers the gap <see cref="AlgorithmsPublicSurfaceTests"/> admits: the compiler copies a constant's value
/// into the code that uses it, so a non-public constant <c>Algorithms</c> uses leaves no trace in its IL.
/// This test reads the source instead. It finds every non-public constant (and member of a non-public enum)
/// declared outside <c>Algorithms</c>, then every place <c>Algorithms/**/*.cs</c> names one, qualified from
/// its top-level type (<c>Oids.KeyAlgorithms.Dsa</c>) or brought in by a <c>using static</c> or a
/// <c>using</c> alias.
/// </summary>
/// <remarks>
/// <para>
/// <c>DiagnosticIds</c> and <c>Common.Oids</c> stay internal until <c>Algorithms</c> is split into its own
/// assembly (BACKLOG.md, BL-190), and there is no other exception. <see cref="Allowed"/> lists exactly the
/// uses that were there when that was decided. It may only shrink: a use that is not listed fails, and so
/// does a listed use that is gone, so the list stays exact. The split deletes this test.
/// </para>
/// <para>
/// It does not see a constant named without qualification by a type that inherits it; no type in
/// <c>Algorithms</c> derives from a library type that declares a non-public constant.
/// </para>
/// </remarks>
public sealed partial class AlgorithmsInternalConstantTests
{
    private const string Layer = $"{Root}.Algorithms";

    private static readonly Assembly Library = typeof(Pkcs11Library).Assembly;

    private static readonly string AlgorithmsRoot =
        Path.Join(RepositoryRoot.Find(), "src", Root, "Algorithms");

    // "File: Constant", file relative to Algorithms/. Shrink-only: never add a line (see the remarks).
    private static readonly string[] Allowed =
    [
        "DESPkcs11.cs: DiagnosticIds.Des",
        "DESPkcs11.cs: DiagnosticIds.UrlFormat",
        "DSAPkcs11.cs: DiagnosticIds.Dsa",
        "DSAPkcs11.cs: DiagnosticIds.UrlFormat",
        "MD5Pkcs11.cs: DiagnosticIds.Md5",
        "MD5Pkcs11.cs: DiagnosticIds.UrlFormat",
        "Pkcs11CertificateExtensions.cs: DiagnosticIds.Dsa",
        "Pkcs11CertificateExtensions.cs: DiagnosticIds.UrlFormat",
        "Pkcs11CertificateExtensions.cs: Oids.Extensions.KeyUsage",
        "Pkcs11CertificateExtensions.cs: Oids.KeyAlgorithms.Dsa",
        "Pkcs11CertificateExtensions.cs: Oids.KeyAlgorithms.EcPublicKey",
        "Pkcs11CertificateExtensions.cs: Oids.KeyAlgorithms.RsaEncryption",
        "Pkcs11CertificateExtensions.cs: Oids.KeyAlgorithms.RsaSsaPss",
        "RC2Pkcs11.cs: DiagnosticIds.Rc2",
        "RC2Pkcs11.cs: DiagnosticIds.UrlFormat",
        "Rfc2898DeriveBytesPkcs11.cs: DiagnosticIds.Rfc2898DeriveBytesPkcs11Constructors",
        "Rfc2898DeriveBytesPkcs11.cs: DiagnosticIds.UrlFormat",
        "SHA1Pkcs11.cs: DiagnosticIds.Sha1",
        "SHA1Pkcs11.cs: DiagnosticIds.UrlFormat",
        "TripleDESPkcs11.cs: DiagnosticIds.TripleDes",
        "TripleDESPkcs11.cs: DiagnosticIds.UrlFormat",
    ];

    // A dotted name: Oids.KeyAlgorithms.Dsa, or Common . Oids on one line.
    [GeneratedRegex(@"@?[A-Za-z_]\w*(?:\s*\.\s*@?[A-Za-z_]\w*)+")]
    private static partial Regex DottedName();

    // using static X.Y; or using Alias = X.Y; (global or not).
    [GeneratedRegex(@"^\s*(?:global\s+)?using\s+(?:static\s+|@?\w+\s*=\s*)(?<target>[\w.\s]+?)\s*;")]
    private static partial Regex UsingStaticOrAlias();

    [Fact]
    public void Algorithms_UsesOnlyTheAllowedInternalConstants()
    {
        string[] found = [.. FindUses()];
        string[] added = [.. found.Except(Allowed, StringComparer.Ordinal)];
        string[] gone = [.. Allowed.Except(found, StringComparer.Ordinal)];

        Assert.True(added.Length == 0,
            "Algorithms uses a non-public constant of the library. Algorithms must build from the public API only "
            + "(see AlgorithmsPublicSurfaceTests); a constant is copied into the caller, so only this test sees it. "
            + "DiagnosticIds and Oids are the one exception, until the project split (BACKLOG.md, BL-190), and only "
            + "for the uses already listed in Allowed: do not add to it. Use a public constant, or declare the value "
            + "in Algorithms:\n" + string.Join("\n", added));
        Assert.True(gone.Length == 0,
            "These allowed uses of an internal constant are gone from Algorithms. Remove them from "
            + "AlgorithmsInternalConstantTests.Allowed, which must stay exact and may only shrink:\n"
            + string.Join("\n", gone));
    }

    // Guards the reflection half: the constants the allow-list names are among those the scan looks for.
    [Fact]
    public void Scan_LooksForDiagnosticIdsAndOids()
    {
        HashSet<string> constants = NonPublicConstants();

        Assert.Contains("DiagnosticIds.UrlFormat", constants);
        Assert.Contains("Oids.KeyAlgorithms.Dsa", constants);
        Assert.Contains("Oids.Extensions.KeyUsage", constants);
    }

    private static IEnumerable<string> FindUses()
    {
        HashSet<string> constants = NonPublicConstants();
        HashSet<string> holders = [.. constants.Select(c => c[..c.LastIndexOf('.')])];

        return Directory.EnumerateFiles(AlgorithmsRoot, "*.cs", SearchOption.AllDirectories)
            .SelectMany(path => File.ReadLines(path)
                .Where(line => !line.TrimStart().StartsWith("//", StringComparison.Ordinal))
                .SelectMany(line => UsesIn(line, constants, holders))
                .Select(use => $"{Path.GetRelativePath(AlgorithmsRoot, path).Replace('\\', '/')}: {use}"))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal);
    }

    // The constants a line names, and the holder types a using static or a using alias brings in.
    private static IEnumerable<string> UsesIn(string line, HashSet<string> constants, HashSet<string> holders)
    {
        Match directive = UsingStaticOrAlias().Match(line);
        if (directive.Success)
        {
            return Suffixes(Normalize(directive.Groups["target"].Value))
                .Where(holders.Contains)
                .Select(holder => $"using {holder}");
        }

        return DottedName().Matches(line)
            .SelectMany(m => SubNames(Normalize(m.Value)))
            .Where(constants.Contains);
    }

    private static string Normalize(string dotted)
        => string.Join('.', dotted.Split('.', StringSplitOptions.TrimEntries).Select(part => part.TrimStart('@')));

    // A.B.C -> A.B.C, B.C, C: the name as written after any namespace qualification.
    private static IEnumerable<string> Suffixes(string dotted)
    {
        string[] parts = dotted.Split('.');
        return Enumerable.Range(0, parts.Length).Select(i => string.Join('.', parts[i..]));
    }

    // A.B.C -> every contiguous run of parts: a constant may be followed by a member access (X.Length).
    private static IEnumerable<string> SubNames(string dotted)
    {
        string[] parts = dotted.Split('.');
        return Enumerable.Range(0, parts.Length)
            .SelectMany(start => Enumerable.Range(start + 1, parts.Length - start)
                .Select(end => string.Join('.', parts[start..end])));
    }

    /// <summary>
    /// "<c>TopLevelType.Nested.Constant</c>" for every constant outside <c>Algorithms</c> that a consumer of
    /// the library could not name: a non-public field, or any field of a type that is not visible outside
    /// the assembly. Enum members are constants too.
    /// </summary>
    private static HashSet<string> NonPublicConstants()
        => [.. Library.GetTypes()
            .Where(t => t.Namespace is not null && t.Namespace.StartsWith(Root, StringComparison.Ordinal)
                && !(t.Namespace == Layer || t.Namespace.StartsWith(Layer + ".", StringComparison.Ordinal)))
            .SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Where(f => f.IsLiteral && (!t.IsVisible || f.IsAssembly || f.IsFamilyAndAssembly))
                .Select(f => $"{QualifiedName(t)}.{f.Name}"))];

    // Outer+Inner`1 -> Outer.Inner
    private static string QualifiedName(Type type)
    {
        string name = type.Name.Split('`')[0];
        return type.DeclaringType is null ? name : $"{QualifiedName(type.DeclaringType)}.{name}";
    }
}
