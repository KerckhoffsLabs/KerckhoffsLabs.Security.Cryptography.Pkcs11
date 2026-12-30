using System.Text.RegularExpressions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Architecture;

/// <summary>
/// The BCL-shaped adapters in <c>Algorithms/</c> follow the runtime's convention: a provider that returns an output of
/// the wrong length is a <c>CryptographicException</c> (here <c>Pkcs11ModuleContractException</c>), never an
/// <see cref="InvalidOperationException"/>, which a <c>catch (CryptographicException)</c> written against <c>RSA</c> or
/// <c>AesGcm</c> misses. And they do not turn an <see cref="InvalidOperationException"/> into a
/// <c>CryptographicException</c>: that rewrap once hid the session's concurrent-use guard, the BCL's misuse-of-state
/// exception, behind a token failure. Comments are not code and are skipped.
/// </summary>
public sealed partial class AlgorithmsExceptionShapeTests
{
    private static readonly string AlgorithmsRoot =
        Path.Join(RepositoryRoot.Find(), "src", "KerckhoffsLabs.Security.Cryptography.Pkcs11", "Algorithms");

    // From "new InvalidOperationException(" to the end of its statement: a message may span lines.
    [GeneratedRegex(@"new\s+InvalidOperationException\s*\((?<args>[^;]*);", RegexOptions.Singleline)]
    private static partial Regex InvalidOperationThrow();

    [GeneratedRegex(@"catch\s*\(\s*InvalidOperationException\b")]
    private static partial Regex InvalidOperationCatch();

    private static IEnumerable<(string File, string Code)> AlgorithmsSources()
        => Directory.EnumerateFiles(AlgorithmsRoot, "*.cs", SearchOption.AllDirectories)
            .Select(path => (Path.GetRelativePath(AlgorithmsRoot, path), string.Join('\n', File.ReadLines(path)
                .Where(line => !line.TrimStart().StartsWith("//", StringComparison.Ordinal)))));

    [Fact]
    public void Algorithms_ThrowNoInvalidOperationException_ForAModuleOutput()
    {
        string[] violations = [.. AlgorithmsSources()
            .SelectMany(source => InvalidOperationThrow().Matches(source.Code)
                .Where(m => m.Groups["args"].Value.Contains("returned", StringComparison.OrdinalIgnoreCase))
                .Select(m => $"{source.File}: {m.Value.ReplaceLineEndings(" ")}"))];

        Assert.True(violations.Length == 0,
            "An InvalidOperationException for what the module returned; throw Pkcs11ModuleContractException instead:\n" +
            string.Join("\n", violations));
    }

    [Fact]
    public void Algorithms_CatchNoInvalidOperationException()
    {
        string[] violations = [.. AlgorithmsSources()
            .Where(source => InvalidOperationCatch().IsMatch(source.Code))
            .Select(source => source.File)];

        Assert.True(violations.Length == 0,
            "An adapter catches InvalidOperationException, which would hide the session's concurrent-use guard; let it " +
            "propagate, and give a library-raised failure a CryptographicException type of its own:\n" +
            string.Join("\n", violations));
    }
}
