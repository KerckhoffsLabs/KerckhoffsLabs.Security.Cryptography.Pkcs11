using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;

/// <summary>
/// Puts the random inputs of an example-based case, in hex, into its failure message, so that a failure that
/// depends on the bytes drawn (a leading zero, a byte equal to a separator) can be replayed from the log. The
/// property-based cases need none of this: CsCheck and FsCheck already report the shrunk input and its seed.
/// </summary>
/// <remarks>
/// Name public values only: data, plaintext, IVs, nonces, associated data, ciphertexts, signatures, public keys.
/// Never a key value, a derived secret or anything else read from a sensitive object: a test log is public, and a
/// failing CI run publishes it.
/// </remarks>
internal static class InputsOnFailure
{
    // Enough to replay any input the cases draw, without a megabyte of hex in a log.
    private const int MaxBytesShown = 2048;

    /// <summary>
    /// Runs <paramref name="body"/>; when it throws anything but a skip, throws an <see cref="XunitException"/> whose
    /// message is the original one followed by each of <paramref name="inputs"/> in hex, with the original exception
    /// as its inner exception.
    /// </summary>
    internal static void Run(Action body, params (string Name, byte[] Value)[] inputs)
    {
        try
        {
            body();
        }
        catch (Exception ex) when (ex is not SkipException)
        {
            throw new XunitException($"{ex.Message}{Environment.NewLine}{Describe(inputs)}", ex);
        }
    }

    /// <summary>One line per input: its name, its length and its bytes in hex (the first
    /// <see cref="MaxBytesShown"/> of them).</summary>
    internal static string Describe(params (string Name, byte[] Value)[] inputs) =>
        "Inputs:" + string.Concat(inputs.Select(input =>
            $"{Environment.NewLine}  {input.Name} ({input.Value.Length} bytes): " +
            (input.Value.Length <= MaxBytesShown
                ? Convert.ToHexString(input.Value)
                : $"{Convert.ToHexString(input.Value, 0, MaxBytesShown)}... ({input.Value.Length - MaxBytesShown} more)")));
}
